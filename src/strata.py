#!/usr/bin/env python3
"""STRATA — a database whose native material is proof.

STRATA is NOT a SQLite/Postgres rival. General-purpose storage is a
solved problem; STRATA does not pretend otherwise. STRATA is a sealed
store for data that has to be *provable*, not just present:

  * Every write seals a receipt into a hash-chained append-only log.
    The chain is the store's spine; payloads live beside it, named by
    the hash in their receipt, never inside it.
  * Reads can be verified. `verify` walks the whole chain and names
    the exact link where anything was altered, lost, or left torn.
  * History is queryable. Overwriting a key keeps the old version;
    a time-travel read returns the value the store held at a chain
    position or a timestamp, with the receipts that prove it.
  * Deletion is provable. Expiry seals an expiry receipt into the
    chain FIRST, then the payload leaves the disk. Afterwards anyone
    can verify the deletion happened, and when, and what hash left —
    without the content. (The Ola stone-#33 order: the order is the
    proof.)
  * Crashes are honest. The commit point is stated in advance: an
    entry is committed when its complete line has been appended to
    chain.jsonl and fsynced. A payload with no entry is uncommitted
    scrap; a partial final line is a torn tail that was never
    committed. Verify NEVER rewrites the store (the Ola stone-#40
    rule): it names the scrap. Only opening the store for write —
    the owner's hand — clears scrap, and it reports what it cleared.

v2 additions (each opt-in per store, each proven in
proofs/run_proofs2.py; a v1 store behaves exactly as v1):

  * Authorship. A store with an `identity.json` key file is a SIGNED
    store: the writer periodically seals an `anchor` entry carrying
    an Ed25519 signature over the chain head it attests. Hashes alone
    give tamper-evidence against edits; anchors give proof of who
    wrote the chain, and a wholesale rewrite with recomputed hashes
    — undetectable in v1 — fails signature verification. Entries
    after the last anchor are hash-bound only until the next anchor
    lands; `verify` always states how far the signature reaches
    (`signed_through`). The signature scheme is Ed25519 (RFC 8032),
    the same scheme as Ola's olaid, in extended coordinates.
  * Sealed checkpoints. A `checkpoint` entry seals the hash of a
    snapshot of all entry metadata up to a chain position. Opening a
    store may start from the latest valid checkpoint instead of
    re-deriving state from genesis; a forged checkpoint fails like
    any forged entry, and full `verify` always recomputes the
    snapshot from the real entries. A payload cache (bounded,
    in-memory) holds only bytes whose hash matched their seal at
    load time; `verify` never reads through it.
  * Group commit. `store.batch()` seals many entries with ONE fsync.
    Batched entries carry a `batch` marker and the last carries
    `batch_count`; a batch whose end marker never sealed is, by the
    scan rule, uncommitted scrap — a crash loses at most the unsealed
    batch, named as such, never a sealed record, never part of a
    batch presented as whole. Outside a batch, `put` keeps v1
    semantics: sealed and fsynced before it returns.
  * Server mode. `strata.py serve DIR` runs ONE process that owns
    the chain and its write lock; many clients submit reads and
    writes over localhost HTTP, serialized at the owner. Multi-writer
    safety is serialization, not distributed locking. The server
    binds loopback only and requires a shared-secret token file.

v3 additions (each opt-in per store, each proven in
proofs/run_proofs3.py, proofs/run_proofs4.py, proofs/fuzz.py and
bindings/; a v1/v2 store behaves exactly as before):

  * Encryption at rest. A store created with encrypt=True seals
    every payload under a per-record key wrapped by a master key
    held in the environment (never in the store). Expiry becomes
    cryptographic shredding: the record key is destroyed with the
    payload, so a surviving ciphertext copy is unrecoverable.
    verify() judges content fully with the key and structurally
    without it, and says which it did.
  * Sealed secondary indexes. An `index` entry seals the hash of
    a name -> seqs mapping computed from the chain; verify()
    recomputes it from the real entries, so a forged index is
    caught like a forged checkpoint. lookup() names its source.
  * Store-level compaction. A `compact` entry seals a witnessed
    summary (every departing seq with its hash) under an attested
    horizon, then superseded/expired payloads leave the disk.
    The chain is never rewritten and stays walkable; reads into
    the range answer "compacted", receipts attached.
  * Replication. A signed store exports a signed head statement;
    a peer holding the statement detects even a key-theft
    wholesale rewrite (HEAD_DISAGREES_WITH_ANCHOR) and refuses
    forks (FORK_DETECTED). Deployed between two machines
    on a 15-minute timer.
  * Bindings. Eri programs get storage powers under `grant
    strata` (strata_put/get/append/read/verify), and a sink
    lands Soma's sealed receipts into STRATA streams, Soma
    remaining the judge of its own chains.

v4 additions (proofs/run_proofs5.py and bindings/; a v1–v3 store
behaves exactly as before):

  * The query layer. ask() runs questions over records and
    streams — field predicates over JSON payloads, key/stream
    scopes, seq/ts windows, as-of reads by chain position or
    timestamp, and count/sum/min/max aggregations — on plans
    that name themselves (index / index+tail / scan) and are
    proven plan-independent: a plan may change the cost, never
    the answer. An answer can be SEALED as a `query` entry and
    later re-judged by recompute (verify_query_receipt);
    derived views (build_view / read_view) materialize answers
    as sealed entries that state their own freshness and name
    their departed sources. Eri gains a sixth verb, strata_ask,
    under the same grant.

v5 additions (the five improvements; proofs/run_proofs6.py
gates (y)-(ac); a v1–v4 store behaves exactly as before unless
it opts in, with ONE deliberate default change — signing):

  * Signed by default. create() signs unless sign=False is
    passed explicitly; the opt-out is a named act, recorded in
    store.json at creation. Stores created before v5 carry no
    store.json and keep their own terms (signing_mode "legacy").
  * Witnessed heads. A signed store exports the same signed
    head statement bindings/replication.py defined, and can
    anchor it at the Eri verify registry (:8792), which keeps a
    monotonic book of held statements. verify(anchored=True)
    judges the local chain AND the registry's held statement:
    a tail-truncated copy — the fuzz campaign's unbeaten shape —
    is caught by name (HEAD_BEYOND_ANCHOR) in anchored mode,
    while plain verify keeps giving its honest-shorter-store
    answer beside it. An unreachable registry reports
    UNWITNESSED, never a silent downgrade.
  * Segment packing. Stores created with pack=True (or migrated
    by pack_existing()) keep payload bytes in sealed segment
    files: records are appended to a pending segment, and a
    `segment` chain entry seals a manifest (file hash + every
    record's offset/length) over a filled segment. Reads resolve
    both layouts. Expiry and compaction repack a sealed segment
    without the departing record — the bytes leave, under the
    manifest discipline. Group commit fsyncs one segment file
    per batch instead of one file per payload.
  * A persistent, self-verifying disk cache. Verified payload
    bytes are kept in cache/cache.bin keyed by their sealed
    payload hash; an entry is served only after its bytes hash
    to the key they were fetched under, so a poisoned cache
    entry detects itself and is dropped and refetched. The
    cache holds exactly the bytes that lie on disk in the
    payloads (envelopes for encrypted stores — never plaintext
    the store itself does not hold), and expiry/compaction
    tombstone its records, so provable deletion is not undone
    by a cache copy. The cache is never the only copy.
  * Key rotation. rotate_master_key(new) re-wraps every record
    key under a new master key — payloads are never re-encrypted
    — as a sealed act (keyrotate begin/done entries). The
    dual-key window is stated where it is defined; an
    interrupted rotation is a named state (KEY_ROTATION_
    INCOMPLETE) that verify reports as a warning, and finishing
    or reversing it is the same call with both keys in hand.
    The home-grown encryption construction stays named as
    unreviewed; rotation does not launder that fact.

v9 (adopted Dec 24, 2026, on the owner's decision, from the
Memory Trial 002 engineering proposal; proven in
memory-trial-002/ and ADOPTION-REPORT.md):

  * The verify-before-write guard is store policy, no longer a
    candidate module beside the store. A writable open judges
    the chain exactly as it lies on disk (a fresh read-only
    verify): verification errors, or — in a signed store — any
    entry beyond signed coverage, refuse the open for write
    with UNVERIFIED_TAIL, before any mutation, prescribing the
    one named repair, quarantine_unverified_tail. Every seal
    also re-checks that the on-disk head is still the head this
    session verified, so a foreign append or rewrite behind an
    open writer is refused at the next seal, not discovered at
    the next audit. What the guard does NOT do: re-verify the
    deep prefix per write — a silent edit below the head is
    caught at the frontier, at audit, or not at all until then;
    "verified" for the deep prefix means as of the last audit.
  * Hybrid anchoring (policy P3) replaces the entry-count-only
    rule: a signed store anchors at the FIRST of 100 entries,
    1 MiB of unsigned payload bytes, or 120 seconds since the
    last anchor while a writer lives (a daemon timer thread,
    serialized with every sealing path). The entry and byte
    bounds hold unconditionally (checked at write time); the
    time bound holds while the writer process lives. A clean
    close still seals the tail. Inside any unsigned window the
    protection is refusal-to-establish, not fault detection —
    a consistent suffix rewrite of the window verifies VALID
    and is judged by coverage, exactly as before; the window
    is a security parameter, now bounded in three dimensions.

v10 (built Dec 24, 2026, on the owner's decision, from the same
proposal's Part A — the incremental guard and the verified-
frontier checkpoint, VFC):

  * The guard no longer pays a full verify at every writable
    open. It carries a verified frontier forward in a small
    signed record — the VFC — that binds the store's identity,
    the frontier seq and entry hash, the signed-coverage claim
    and the anchor that establishes it, a digest of the
    per-entry fact spill, and its own predecessor's hash, under
    the store signer's key. The record is sealed into the chain
    as an entry of kind "vfc" at the moment it is minted; the
    external vfc.json is the fast path, the chain entry the
    durable copy, and a disagreement between them voids the
    frontier. A writable open validates the VFC (signature,
    store binding, the two O(1) spot-checks — the frontier
    entry's hash and the coverage anchor's signature and claim),
    checks it against the witnessed tip when a witness record
    exists, and then verifies only the segment past the
    frontier, entry by entry. A void VFC is never repaired by
    editing: the open falls back to the v9 full verify, and the
    frontier is re-established from it. The one judgment the
    VFC layer adds of its own is rollback: a presented tip that
    does not descend from a witnessed tip refuses the open by
    name (VFC_ROLLBACK_DETECTED). Unwitnessed rollback — a
    store rolled back together with, or in the absence of, its
    witness record — remains undetectable by construction; the
    witnessed cadence is the rollback window, a parameter, not
    a solved problem.
  * The proposal's named weakening travels with the design,
    repeated, not buried: the incremental guard detects a
    silent edit of the already-verified prefix only at the
    frontier entry, at a spot-check (edits that propagate
    hashes to the frontier), or at periodic full audit.
    "Verified" for the deep prefix means verified as of the
    frontier attestation and the last audit — not re-verified
    at this open. The invariant itself is unchanged: no write
    extends an unverified tail.
  * Scope notes, stated: the VFC path declines encrypted
    stores (their payload hashes are not hashes of the bytes
    on disk) and unsigned stores (no signer exists to attest);
    both keep the v9 full-verify open. Writer-envelope
    signatures (the memory lane's writer_sig / origin_sig)
    remain the independent verifier's layer, exactly as under
    v9 — the guard judges chain integrity and coverage, not
    envelope provenance.

v12 (built Dec 25, 2026, on the owner's ruling — witness
placement, the v10 report's §7.2 sub-decision called):

  * The VFC tip is witnessed in a second place: a remote
    witness service on an INDEPENDENT machine (a strata-witness
    service, the same service that holds the head-statement
    book; the witness carries the tip book as its second
    protocol). Every mint, after
    the local sibling witness is written, the signed tip is
    also offered to the remote witness (POST /vfc-tip), whose
    book is monotonic per store: a tip only ever advances it,
    a regressed or conflicting tip is refused by name, and no
    client act moves it backward or erases it. A writable
    open reads the remote book back (GET /vfc-tip/<store_id>),
    validates the held tip under the store's own key exactly
    as it validates the local one, and judges descent from it
    with the same rule: a presented tip that does not descend
    from the REMOTE witnessed tip refuses the open by the
    same name (VFC_ROLLBACK_DETECTED, the refusal carrying
    which witness's evidence fired). This narrows the v10
    residual: rolling a store back together with its local
    witness no longer suffices — the remote book, on another
    machine, still holds the tip the rollback erased. What
    remains is named, not solved: checkpoints minted since
    the last SUCCESSFUL remote witness write are covered only
    by the local witness (a mint whose remote offer failed
    still seals locally; the failure and the last witnessed
    counter are recorded in the sibling state file
    <store>.vfcremote.json and surfaced in vfc_status at every
    open — unwitnessed is a named state, never a silent one),
    and a rollback that also replaces the remote book, or
    reaches the store while the witness is unreachable and is
    never again compared against it, is outside this
    mechanism's evidence. The witness is configured by the
    vfc_witness_url constructor argument or the
    STRATA_WITNESS_URL environment variable (the variable the
    shadows' dual-witness wrapper already exports); unset,
    the store behaves exactly as v11 — local witnessing only.
    Placement honesty, stated: the remote witness is the
    owner's infrastructure under the same operator as the
    store. This closes the same-disk failure mode; it is not
    organizational independence, and claims neither.

Single writer (one process, enforced by flock), many readers.
Standard library only.

Layout of a store directory:
    chain.jsonl      the spine: one JSON receipt per line
    payloads/<seq>   the payload bytes for the entry with that seq
    checkpoints/<seq>  snapshot bytes for the checkpoint entry <seq>
    identity.json    (signed stores) the owner's key file, mode 0600
    vfc.json         (v10) the latest verified-frontier checkpoint
    vfc-spill.bin    (v10) the per-entry fact spill the VFC binds
    LOCK             the single-writer flock file

Usage:
    python3 strata.py init   DIR [--no-sign] [--encrypt] [--pack]
    python3 strata.py put    DIR KEY VALUE [--ttl SECONDS] [--file PATH]
    python3 strata.py get    DIR KEY [--as-of SEQ] [--at TS] [--json]
    python3 strata.py history DIR KEY [--json]
    python3 strata.py append DIR STREAM VALUE [--ttl SECONDS]
    python3 strata.py read   DIR STREAM [--start N] [--count N] [--json]
    python3 strata.py expire DIR (--seq N | --key KEY)
    python3 strata.py sweep  DIR
    python3 strata.py anchor DIR
    python3 strata.py anchor-head DIR [--registry URL]
    python3 strata.py pack   DIR
    python3 strata.py rotate-key DIR   (new key in STRATA_STORE_KEY_NEW)
    python3 strata.py checkpoint DIR
    python3 strata.py index  DIR (key|stream)
    python3 strata.py lookup DIR (key|stream) NAME
    python3 strata.py compact DIR BEFORE_SEQ
    python3 strata.py ask    DIR QUERY_JSON [--plan P] [--seal]
    python3 strata.py verify-query DIR SEQ
    python3 strata.py view   DIR NAME QUERY_JSON
    python3 strata.py read-view DIR NAME [--json]
    python3 strata.py verify-view DIR NAME
    python3 strata.py verify DIR [--json] [--pubkey HEX]
                                 [--anchored] [--registry URL]
    python3 strata.py serve  DIR --token-file PATH [--port N]

Exit codes: 0 ok · 2 integrity fault (verify found the chain wanting)
            3 store/usage fault (missing key, locked store, ...).
"""

import base64
import fcntl
import functools
import hashlib
import hmac
import json
import os
import secrets
import shutil
import struct
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import OrderedDict

GENESIS = "0" * 64
CHAIN_FILE = "chain.jsonl"
PAYLOAD_DIR = "payloads"
CHECKPOINT_DIR = "checkpoints"
LOCK_FILE = "LOCK"
IDENTITY_FILE = "identity.json"

DEFAULT_ANCHOR_EVERY = 100     # entries between signed anchors
DEFAULT_ANCHOR_BYTES = 1024 * 1024   # v9 (P3): unsigned payload bytes
                               # between anchors, whichever comes first
DEFAULT_ANCHOR_SECONDS = 120.0  # v9 (P3): seconds between anchors while
                               # a writer lives (memory-lane parameters)
DEFAULT_CACHE_BYTES = 16 * 1024 * 1024
ANCHOR_DOMAIN = "STRATA-ANCHOR-v1"

# v10 (the verified-frontier checkpoint): the guard's carried
# state, made testimony. The VFC is a small signed record; the
# spill is the fixed-width per-entry fact file its digest binds.
VFC_FILE = "vfc.json"
VFC_SPILL_FILE = "vfc-spill.bin"
VFC_DOMAIN = "STRATA-VFC-v1"
VFC_TIP_DOMAIN = "STRATA-VFC-TIP-v1"
VFC_STORE_ID_DOMAIN = b"STRATA-STORE-ID-v1"
DEFAULT_VFC_EVERY = 100        # seals between frontier checkpoints
                               # (None selects this; 0 disables v10)
VFC_SPILL_RECORD = 81          # bytes per spill record, fixed width

# v12 (witness placement — the owner's ruling, Dec 25, 2026):
# the VFC tip is also witnessed at a remote witness service on
# an independent machine (a remote strata-witness's tip book),
# configured by the STRATA_WITNESS_URL environment variable —
# the same variable a dual-witness wrapper exports for the
# head-statement book — or the vfc_witness_url
# constructor argument. The last remote-witness outcome is a
# sibling state file, on the witness/audit pattern:
# <store>.vfcremote.json beside the store directory.
VFC_REMOTE_SUFFIX = ".vfcremote.json"
VFC_WITNESS_TIMEOUT = 10       # seconds; a mint never waits on
                               # the witness longer than this,
                               # and never fails for its silence

# v11 (the deep-prefix policy — the owner's ruling, Dec 24, 2026:
# C2 + C4 audits, R2 + R4 response, per
# DEEP-PREFIX-POLICY-PAPER.md): the audit of record, the
# judgment layer's freshness bound, and the hold a fired audit
# sets. The audit record is a sibling append-only file, on the
# VFC witness's pattern: <store>.audit.jsonl beside the store
# directory. It is the one durable record the judgment layer
# consults; hold state is DERIVED from it, never kept beside it.
AUDIT_FILE_SUFFIX = ".audit.jsonl"
AUDIT_MAX_AGE_SECONDS = 24 * 3600   # C4: no ESTABLISHED on an
                               # audit of record older than this

# v5 (the five improvements): signed-by-default bookkeeping, the
# head-statement domain shared with bindings/replication.py (the
# statements are interchangeable), segment packing, the persistent
# disk cache, and key rotation.
STORE_FILE = "store.json"
HEAD_STMT_DOMAIN = "STRATA-REPL-ANCHOR-v1"
DEFAULT_REGISTRY_URL = "http://127.0.0.1:8792"
SEGMENT_DIR = "segments"
PENDING_SEGMENT = "pending.seg"
SEGMENT_TARGET_BYTES = 1024 * 1024    # seal a segment near 1 MiB
SEGMENT_TARGET_RECORDS = 256
CACHE_DIR = "cache"
CACHE_FILE = "cache.bin"
DEFAULT_DISK_CACHE_BYTES = 64 * 1024 * 1024


# ---------------------------------------------------------------- faults

class Fault(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


class IntegrityFault(Fault):
    """The chain as found is not merely torn at the tail — it is
    broken in the middle. Opening for write refuses; nothing is
    silently healed."""


class UnverifiedTailRefusal(Fault):
    """v9 (the adopted verify-before-write guard): the chain's
    tail is unverified — verification errors on disk, or entries
    beyond signed coverage. Raised BEFORE any mutation, at a
    writable open or at a seal whose on-disk head has moved.
    Carries the tail status and prescribes the one named
    repair. First proven as a candidate policy in Memory Trial
    002 (TRIAL-002-EVIDENCE/write_guard.py); adopted into the
    store Dec 24, 2026."""

    def __init__(self, status):
        self.status = status
        super().__init__("UNVERIFIED_TAIL", self._render())

    def _render(self):
        st = self.status
        parts = [
            "write refused — the chain's tail is unverified and "
            "no new entry may extend it.",
            "head seq: %d" % st["head_seq"],
            "signed through seq: %d" % st["signed_through"],
        ]
        if st["unverified_tail_seqs"]:
            parts.append(
                "entries beyond signed coverage: %s"
                % ", ".join(str(x)
                            for x in st["unverified_tail_seqs"]))
        if st["errors"]:
            parts.append(
                "verification errors: %s"
                % "; ".join("%s at seq %s (%s)"
                            % (e["code"], e["seq"], e["message"])
                            for e in st["errors"]))
        parts.append(
            "Prescribed repair: quarantine_unverified_tail — "
            "preserve every entry beyond the last sealing "
            "anchor (and its payload) in a quarantine directory "
            "as evidence, truncate the chain to that anchor, "
            "and re-verify before writing. Quarantine cannot "
            "distinguish a forged tail entry from a "
            "legitimate-but-unsigned one; that "
            "indistinguishability is why the tail is refused, "
            "and the unsigned entries are the repair's cost.")
        return " | ".join(parts)


class VFCRollbackRefusal(Fault):
    """v10: the store as presented does not descend from the
    witnessed verified-frontier tip — its latest VFC is older
    than, or different from, the tip a witness record holds.
    The chain itself may verify perfectly; the refusal is the
    witness's evidence that history the witness saw is missing
    from what is presented. Raised before any mutation. There
    is no automatic repair: restore a copy that descends from
    the witnessed tip, or have the operator re-witness the
    presented tip deliberately, on the record. (A store rolled
    back together with ALL its witness records, or never
    witnessed, raises nothing here — that residual is the
    design's named limit, not an oversight. v12 narrows it:
    with remote witnessing configured, rolling the store back
    together with its LOCAL witness record no longer suffices
    — the remote book must also be replaced, on its own
    machine, before this refusal goes silent.)"""

    def __init__(self, presented, witnessed, source="local"):
        self.presented = presented
        self.witnessed = witnessed
        # v12: which witness's evidence fired — the local
        # sibling record, or the remote witness's book. The
        # judgment is the same; the evidence's reach differs,
        # and the refusal says which.
        self.source = source
        super().__init__(
            "VFC_ROLLBACK_DETECTED",
            "write refused — the presented verified-frontier "
            "tip (counter %s, hash %s) does not descend from "
            "the witnessed tip (counter %s, hash %s) held by "
            "the %s witness; history the witness recorded is "
            "absent from the store as presented. Restore a "
            "copy descending from the witnessed tip, or "
            "re-witness deliberately."
            % (presented.get("vfc_counter"),
               presented.get("vfc_hash"),
               witnessed.get("vfc_counter"),
               witnessed.get("vfc_hash"),
               source))



class AuditHoldRefusal(Fault):
    """v11 (R2): an audit of record fired on this store
    (PAYLOAD_HASH_MISMATCH) and the owner has not lifted the
    hold. A writable open refuses before any mutation, and the
    judgment layer issues no ESTABLISHED over the store, until
    the owner's named act (lift_audit_hold) disposes. Reads
    continue; the audit record names the affected entries and
    the audit result. Nothing lifts the hold automatically —
    not a clean audit, not a recovery, not time."""

    def __init__(self, status):
        self.status = status
        super().__init__(
            "AUDIT_HOLD",
            "write refused — this store is held under the "
            "deep-prefix policy (R2): the audit of record at "
            "%s found PAYLOAD_HASH_MISMATCH at seq(s) %s, and "
            "the hold lifts only on the owner's review "
            "(lift_audit_hold). Reads are unaffected; the "
            "audit record beside the store names the finding "
            "in full."
            % (time.strftime("%Y-%m-%d %H:%M:%S",
                             time.localtime(status["audit_ts"])),
               ", ".join(str(x)
                         for x in status["mismatch_seqs"])))

# ---------------------------------------------------------------- helpers

def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(entry: dict) -> bytes:
    """The bytes an entry's hash covers: everything but the hash."""
    body = {k: v for k, v in entry.items() if k != "hash"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _entry_hash(entry: dict) -> str:
    return _sha256(_canonical(entry))


def _entry_hash_as_sealed(entry: dict) -> str:
    """The entry's hash as it was sealed: _entry_hash over the
    entry as it lies on disk. In-memory copies of stream
    entries carry a derived "position" field the sealed bytes
    never had; any recomputation over a loaded entry must
    exclude it, or a healthy stream entry fails its own hash."""
    return _entry_hash({k: v for k, v in entry.items()
                        if k != "position"})


def _fsync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _as_bytes(value) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8")
    raise Fault("BAD_VALUE", "values must be bytes or str, got %s"
                % type(value).__name__)


# ------------------------------------------------- Ed25519 (RFC 8032)
# The same signature scheme as Ola's olaid (pure Ed25519), computed
# in extended coordinates: ~50x faster than the affine reference form
# (measured: sign ~2.5 ms, verify ~8 ms on this VM, vs ~375/437 ms).
# Signatures are byte-identical to olaid's — Ed25519 is deterministic
# — and the implementation is cross-checked against olaid and the
# RFC 8032 test vectors in proofs/run_proofs2.py.

_ED_Q = 2 ** 255 - 19
_ED_L = 2 ** 252 + 27742317777372353535851937790883648493
_ED_D = -121665 * pow(121666, _ED_Q - 2, _ED_Q) % _ED_Q
_ED_I = pow(2, (_ED_Q - 1) // 4, _ED_Q)


def _ed_xrecover(y):
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_Q - 2, _ED_Q) % _ED_Q
    x = pow(xx, (_ED_Q + 3) // 8, _ED_Q)
    if (x * x - xx) % _ED_Q != 0:
        x = (x * _ED_I) % _ED_Q
    if x % 2 != 0:
        x = _ED_Q - x
    return x


_ED_BY = 4 * pow(5, _ED_Q - 2, _ED_Q) % _ED_Q
_ED_BX = _ed_xrecover(_ED_BY)
_ED_B = (_ED_BX, _ED_BY, 1, _ED_BX * _ED_BY % _ED_Q)
_ED_IDENTITY = (0, 1, 1, 0)


def _ed_add(P, Q):
    X1, Y1, Z1, T1 = P
    X2, Y2, Z2, T2 = Q
    A = (Y1 - X1) * (Y2 - X2) % _ED_Q
    Bv = (Y1 + X1) * (Y2 + X2) % _ED_Q
    C = 2 * _ED_D * T1 * T2 % _ED_Q
    D = 2 * Z1 * Z2 % _ED_Q
    E = Bv - A
    F = D - C
    G = D + C
    H = Bv + A
    return (E * F % _ED_Q, G * H % _ED_Q, F * G % _ED_Q, E * H % _ED_Q)


def _ed_dbl(P):
    X1, Y1, Z1, _T = P
    A = X1 * X1 % _ED_Q
    Bv = Y1 * Y1 % _ED_Q
    C = 2 * Z1 * Z1 % _ED_Q
    D = -A % _ED_Q
    E = (X1 + Y1) ** 2 - A - Bv
    G = D + Bv
    F = G - C
    H = D - Bv
    return (E * F % _ED_Q, G * H % _ED_Q, F * G % _ED_Q, E * H % _ED_Q)


def _ed_scalarmult(P, e):
    Q = _ED_IDENTITY
    for bit in bin(e)[2:]:
        Q = _ed_dbl(Q)
        if bit == "1":
            Q = _ed_add(Q, P)
    return Q


def _ed_encodepoint(P):
    X, Y, Z, _T = P
    zi = pow(Z, _ED_Q - 2, _ED_Q)
    x = X * zi % _ED_Q
    y = Y * zi % _ED_Q
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _ed_decodepoint(s):
    if len(s) != 32:
        raise ValueError("bad point length")
    bits = int.from_bytes(s, "little")
    y = bits & ((1 << 255) - 1)
    sign = bits >> 255
    if y >= _ED_Q:
        raise ValueError("y out of range")
    x = _ed_xrecover(y)
    if x & 1 != sign:
        x = _ED_Q - x
    return (x, y, 1, x * y % _ED_Q)


def _ed_secret_expand(sk):
    h = hashlib.sha512(sk).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= (1 << 254)
    return h, a


def ed_publickey(sk: bytes) -> bytes:
    _, a = _ed_secret_expand(sk)
    return _ed_encodepoint(_ed_scalarmult(_ED_B, a))


def ed_sign(msg: bytes, sk: bytes, pk: bytes) -> bytes:
    h, a = _ed_secret_expand(sk)
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(),
                       "little") % _ED_L
    Rb = _ed_encodepoint(_ed_scalarmult(_ED_B, r))
    k = int.from_bytes(hashlib.sha512(Rb + pk + msg).digest(),
                       "little") % _ED_L
    S = (r + k * a) % _ED_L
    return Rb + S.to_bytes(32, "little")


def ed_degenerate_signature(sig: bytes, pk: bytes):
    """Name the degenerate case a signature presents, or None —
    the standalone Eri verifier's vocabulary
    (signature_degenerate_all_zero /
    signature_degenerate_small_order_pubkey /
    signature_degenerate_small_order_r), ported under
    CRYPTOGRAPHIC ASSURANCE 001's repair. This implementation
    is STRATA's own copy of the scheme, so the guard is ported,
    not imported: a small-order public key or R component
    constrains the verification equation to a handful of
    values, so messages nobody signed can satisfy it — the
    identity pair (A = R = identity, S = 0) satisfies it for
    every message."""
    if len(sig) != 64 or len(pk) != 32:
        return None
    if pk == bytes(32) and sig == bytes(64):
        return "signature_degenerate_all_zero"
    try:
        A = _ed_decodepoint(pk)
        R = _ed_decodepoint(sig[:32])
    except Exception:
        return None
    ident = b"\x01" + bytes(31)
    if _ed_encodepoint(_ed_scalarmult(A, 8)) == ident:
        return "signature_degenerate_small_order_pubkey"
    if _ed_encodepoint(_ed_scalarmult(R, 8)) == ident:
        return "signature_degenerate_small_order_r"
    return None


# The verification policy every verdict reached through this
# module is judged under (the Q10 policy-identifier repair:
# verdicts name the policy they were reached under; verdicts
# produced before this identifier existed carry none and are
# pre-policy verdicts).
VERIFICATION_POLICY = "strata-strict-1"


def ed_checkvalid(sig: bytes, msg: bytes, pk: bytes) -> bool:
    if len(sig) != 64 or len(pk) != 32:
        return False
    if ed_degenerate_signature(sig, pk) is not None:
        return False
    try:
        R = _ed_decodepoint(sig[:32])
        A = _ed_decodepoint(pk)
    except Exception:
        return False
    S = int.from_bytes(sig[32:], "little")
    if S >= _ED_L:
        return False
    k = int.from_bytes(hashlib.sha512(sig[:32] + pk + msg).digest(),
                       "little") % _ED_L
    return _ed_encodepoint(_ed_scalarmult(_ED_B, S)) == \
        _ed_encodepoint(_ed_add(R, _ed_scalarmult(A, k)))


# --------------------------------------- payload encryption (v3)
# STRATA v1/v2 proved what was written; it never hid it — a payload
# file was the plaintext, readable by anyone who could read the
# disk. v3 item 1 closes that for stores created with encrypt=True:
#
#   * Each payload entry gets its own random 32-byte RECORD KEY.
#     The payload is sealed with an HMAC-SHA256 keystream (a
#     counter-mode stream built from the one hash this codebase
#     already trusts) and an HMAC tag over (seq, nonce, ciphertext)
#     — tamper-evidence that does not depend on the chain.
#   * The record key is WRAPPED (encrypted + tagged) under the
#     store's MASTER KEY and kept in keys/<seq> (mode 0600). The
#     master key itself is NEVER stored in the store: it lives in
#     the environment variable the store's encryption.json marker
#     names (default STRATA_STORE_KEY), hex-encoded. Custody of
#     that variable is the confidentiality boundary, exactly as
#     custody of identity.json's secret is the authorship boundary.
#   * The chain entry carries "enc": 1 and keeps payload_hash over
#     the PLAINTEXT — the hash testimony, expiry receipts, and
#     anchors attest is unchanged; encryption is a property of the
#     bytes at rest, not of the record.
#   * Expiry becomes CRYPTOGRAPHIC SHREDDING: alongside the v1
#     payload unlink, the record key file is destroyed. After that,
#     even a surviving copy of the ciphertext (a backup, a snapshot,
#     a stolen disk image) is unrecoverable noise — the key that
#     could open it exists nowhere.
#   * verify() judges an encrypted store WITHOUT the master key as
#     far as it honestly can: chain, envelope structure, key-file
#     presence. With the key it also opens every envelope and
#     checks tag + plaintext hash. Its verdict states which of the
#     two it did (content_checked), never rounding up.

ENC_DOMAIN = "STRATA-ENC-v1"
KEYS_DIR = "keys"
INDEX_DIR = "indexes"
ENCRYPTION_FILE = "encryption.json"
DEFAULT_KEY_ENV = "STRATA_STORE_KEY"


def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes,
                 length: int = 32) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]),
                     hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def _keystream(key: bytes, nonce: bytes, nbytes: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < nbytes:
        out += hmac.new(key, nonce + counter.to_bytes(8, "big"),
                        hashlib.sha256).digest()
        counter += 1
    return bytes(out[:nbytes])


def _enc_seal(key: bytes, plaintext: bytes, seq: int) -> bytes:
    """Seal one payload under its record key. The on-disk form is a
    JSON envelope (base64 fields) — self-describing, greppable as
    structure, opaque as content."""
    nonce = secrets.token_bytes(16)
    ct = bytes(a ^ b for a, b in
               zip(plaintext, _keystream(key, nonce, len(plaintext))))
    tag = hmac.new(key, b"tag" + seq.to_bytes(8, "big") + nonce + ct,
                   hashlib.sha256).digest()
    env = {"v": 1, "alg": "HS256-STREAM",
           "nonce": base64.b64encode(nonce).decode("ascii"),
           "ct": base64.b64encode(ct).decode("ascii"),
           "tag": base64.b64encode(tag).decode("ascii")}
    return json.dumps(env, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def _enc_open(key: bytes, blob: bytes, seq: int) -> bytes:
    """Open an envelope. Raises Fault(PAYLOAD_DECRYPT_FAILED) on any
    structural or tag failure — a ciphertext that does not open is
    tampering or loss, never a silent empty read."""
    try:
        env = json.loads(blob.decode("utf-8"))
        nonce = base64.b64decode(env["nonce"])
        ct = base64.b64decode(env["ct"])
        tag = base64.b64decode(env["tag"])
    except Exception:
        raise Fault("PAYLOAD_DECRYPT_FAILED",
                    "payload for entry %d is not a well-formed "
                    "encryption envelope" % seq)
    want = hmac.new(key, b"tag" + seq.to_bytes(8, "big") + nonce + ct,
                    hashlib.sha256).digest()
    if not hmac.compare_digest(tag, want):
        raise Fault("PAYLOAD_DECRYPT_FAILED",
                    "payload for entry %d fails its encryption tag — "
                    "the ciphertext was altered" % seq)
    return bytes(a ^ b for a, b in
                 zip(ct, _keystream(key, nonce, len(ct))))


def _wrap_key(master: bytes, record_key: bytes, seq: int) -> bytes:
    wrap_key = _hkdf_sha256(master, b"strata-wrap",
                            b"%s/%d" % (ENC_DOMAIN.encode(), seq))
    nonce = secrets.token_bytes(16)
    ct = bytes(a ^ b for a, b in
               zip(record_key, _keystream(wrap_key, nonce, 32)))
    tag = hmac.new(wrap_key, b"wraptag" + nonce + ct,
                   hashlib.sha256).digest()
    return json.dumps(
        {"v": 1, "nonce": base64.b64encode(nonce).decode("ascii"),
         "ct": base64.b64encode(ct).decode("ascii"),
         "tag": base64.b64encode(tag).decode("ascii")},
        sort_keys=True, separators=(",", ":")).encode("utf-8")


def _unwrap_key(master: bytes, blob: bytes, seq: int) -> bytes:
    wrap_key = _hkdf_sha256(master, b"strata-wrap",
                            b"%s/%d" % (ENC_DOMAIN.encode(), seq))
    try:
        env = json.loads(blob.decode("utf-8"))
        nonce = base64.b64decode(env["nonce"])
        ct = base64.b64decode(env["ct"])
        tag = base64.b64decode(env["tag"])
    except Exception:
        raise Fault("RECORD_KEY_UNWRAP_FAILED",
                    "the wrapped record key for entry %d is not "
                    "well-formed" % seq)
    want = hmac.new(wrap_key, b"wraptag" + nonce + ct,
                    hashlib.sha256).digest()
    if not hmac.compare_digest(tag, want):
        raise Fault("RECORD_KEY_UNWRAP_FAILED",
                    "the wrapped record key for entry %d fails its "
                    "tag — wrong master key, or the key file was "
                    "altered" % seq)
    return bytes(a ^ b for a, b in
                 zip(ct, _keystream(wrap_key, nonce, len(ct))))


# ---------------------------------------------------------------- identity

def identity_string(pk: bytes) -> str:
    """Short, human-holdable name for a key (Ola's fingerprint form,
    under STRATA's own prefix)."""
    return "strata:" + hashlib.sha256(pk).hexdigest()[:16]


def _identity_path(store_path):
    return os.path.join(store_path, IDENTITY_FILE)


def create_identity(store_path):
    """Write a fresh key file (mode 0600) into a store directory and
    return (secret, public). The secret never leaves this file;
    only the public key and signatures travel."""
    path = _identity_path(store_path)
    sk = os.urandom(32)
    pk = ed_publickey(sk)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, json.dumps({"secret": sk.hex(),
                                 "public": pk.hex()}).encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    _fsync_dir(store_path)
    return sk, pk


def load_identity(store_path):
    """(secret|None, public) from a store's key file, or None if the
    store has none. A key file holding only a public key is a
    verify-only copy: it can judge signatures but never sign."""
    path = _identity_path(store_path)
    if not os.path.exists(path):
        return None
    with open(path) as f:
        data = json.load(f)
    pk = bytes.fromhex(data["public"])
    sk = bytes.fromhex(data["secret"]) if data.get("secret") else None
    if sk is not None and ed_publickey(sk) != pk:
        raise Fault("IDENTITY_MISMATCH",
                    "the secret in %s does not belong to its public key"
                    % path)
    return sk, pk


def _anchor_message(signer, covers_seq, head):
    return ("%s\n%s\n%d\n%s" % (ANCHOR_DOMAIN, signer, covers_seq,
                                head)).encode("utf-8")


def _head_stmt_message(stmt):
    """The signed bytes of a head statement — the exact format
    bindings/replication.py defined in v3 (same domain string),
    so a statement exported for a replication peer and a
    statement anchored at the Eri registry are the same object,
    judged by the same rule."""
    return ("%s\n%s\n%d\n%d\n%s" % (
        HEAD_STMT_DOMAIN, stmt["signer"], stmt["entries"],
        stmt["signed_through"], stmt["head"])).encode("utf-8")


# ------------------------------------------------- v10: the VFC
# The verified-frontier checkpoint's canonical forms. A VFC body
# is a plain dict; its hash covers every field but sig/vfc_hash,
# and its signature covers the same core under the VFC domain.
# The spill record is the streaming verifier's precedent made
# concrete: one fixed-width 81-byte record per chain entry.

_VFC_KIND_CODES = {"put": 1, "append": 2, "anchor": 3,
                   "checkpoint": 4, "expire": 5, "compact": 6,
                   "segment": 7, "vfc": 8}
_VFC_KIND_NAMES = {v: k for k, v in _VFC_KIND_CODES.items()}


def _vfc_core(body):
    return {k: v for k, v in body.items()
            if k not in ("sig", "vfc_hash")}


def _vfc_canonical(body) -> bytes:
    return json.dumps(_vfc_core(body), sort_keys=True,
                      separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _vfc_hash(body) -> str:
    return _sha256(_vfc_canonical(body))


def _vfc_message(body) -> bytes:
    return (VFC_DOMAIN + "\n").encode("utf-8") \
        + _vfc_canonical(body)


def _vfc_tip_message(tip) -> bytes:
    return ("%s\n%s\n%d\n%s" % (VFC_TIP_DOMAIN, tip["store_id"],
                                tip["vfc_counter"],
                                tip["vfc_hash"])).encode("utf-8")

# ---------------------------------------------------------------
# REPAIR-WITNESS-001 (Dec 27, 2026): the frontier cross-check as
# a judge's act. Until this repair, the witness comparison lived
# only in the engine's writable-open path (_vfc_check_witness)
# and in the verifier agent's supplied-witness route: whether a
# rollback was caught depended on which door the store arrived
# by (verifier battery finding 7b; 5D attempt B3). judge_witness
# below is the one comparison every judging route now performs,
# under the witness policy the repair charter froze: custody
# classes priced in the grade, freshness as frontier coverage,
# and the four grades of charter section 4.3 kept distinct.

WITNESS_GRADE_VALID = "VALID"
WITNESS_GRADE_SUPPLIED = "VALID — WITH SUPPLIED WITNESS"
WITNESS_GRADE_SCOPED = ("VALID — INTERNAL CONSISTENCY ONLY; "
                        "rollback NOT_ESTABLISHED")
WITNESS_GRADE_MISMATCH = "NOT_ESTABLISHED — WITNESS_MISMATCH"
WITNESS_GRADE_UNAVAILABLE = ("NOT_ESTABLISHED — "
                             "WITNESS_UNAVAILABLE")
# One anchor cadence window, in entries: a witness attesting a
# frontier further behind the tip than this is STALE (the grade
# carries the scoped wording and the coverage; the comparison
# itself still runs). The dial is the deployment's
# (DEFAULT_VFC_EVERY); the policy fixes the shape — one window.
WITNESS_STALE_SUFFIX = DEFAULT_VFC_EVERY


def _witness_tip_fault(tip, store_id, signer, public):
    """Name why a witness record is invalid on its own terms, or
    None when it is a genuine attestation by this store's signer
    for this store. Identity is judged before signature, and
    degenerate material is named before the verification
    equation is consulted — the guard's own order. A witness
    invalid on its own terms is refused by name, never silently
    treated as no witness."""
    if not isinstance(tip, dict):
        return "WITNESS_UNREADABLE"
    if tip.get("store_id") != store_id:
        return "WITNESS_STORE_MISMATCH"
    if tip.get("signer") != signer:
        return "ANCHOR_SIGNER_MISMATCH"
    try:
        sig = bytes.fromhex(tip.get("sig", ""))
    except Exception:
        return "WITNESS_SIGNATURE_INVALID"
    if len(sig) != 64:
        return "WITNESS_SIGNATURE_INVALID"
    degen = ed_degenerate_signature(sig, public)
    if degen is not None:
        return degen
    try:
        msg = _vfc_tip_message(tip)
    except Exception:
        return "WITNESS_UNREADABLE"
    if not ed_checkvalid(sig, msg, public):
        return "WITNESS_SIGNATURE_INVALID"
    return None


def judge_witness(path, witness_path=None, pubkey=None):
    """Cross-check a store's chain against its VFC witness —
    the frontier comparison of charter section 3, performed by
    every judging route. Read-only: nothing under `path` is
    opened for writing and nothing is mutated.

    The witness is the sibling record `<store>.vfcwitness.json`
    beside the store directory, or the record at `witness_path`
    when one is supplied (supplied replaces sibling). A witness
    file found INSIDE the store directory is co-located
    (custody class C): it rolls back with the store, so it is
    reported as an observation and treated as no witness.

    Returns a witness block: status (pass / absent / mismatch /
    unavailable / invalid), the charter grade for the situation,
    the custody class a passing grade rests on (B for any
    witness a local judge can read — same-operator, held
    outside the store directory, divergence detection only; a
    local judge cannot establish independent class-A custody
    from a file), coverage when the comparison passes
    (witnessed-through counter and frontier seq, and the
    unwitnessed suffix by length), staleness, and the fault
    name when the witness is invalid or disagrees."""
    out = {"status": "absent", "grade": WITNESS_GRADE_SCOPED,
           "source": None, "custody_class": None, "fault": None,
           "coverage": None, "stale": False}
    ap = os.path.abspath(path)
    base = os.path.basename(ap)
    sibling = os.path.join(os.path.dirname(ap),
                           base + ".vfcwitness.json")
    colocated = os.path.join(ap, base + ".vfcwitness.json")
    if os.path.exists(colocated):
        out["observation"] = ("co-located witness inside the "
                              "store directory ignored "
                              "(custody class C)")
    supplied = witness_path is not None
    wpath = witness_path if supplied else sibling
    out["source"] = "supplied" if supplied else "sibling"
    if not os.path.exists(wpath):
        if supplied:
            out["status"] = "unavailable"
            out["grade"] = WITNESS_GRADE_UNAVAILABLE
        return out
    try:
        with open(wpath) as f:
            tip = json.load(f)
    except Exception:
        out["status"] = "unavailable"
        out["grade"] = WITNESS_GRADE_UNAVAILABLE
        return out
    store_id = None
    try:
        with open(os.path.join(ap, STORE_FILE)) as f:
            store_id = json.load(f).get("store_id")
    except Exception:
        pass
    public = pubkey
    if public is None:
        try:
            with open(os.path.join(ap, "identity.json")) as f:
                public = bytes.fromhex(json.load(f)["public"])
        except Exception:
            public = None
    if public is None or store_id is None:
        # A witness is present but this judge holds nothing to
        # validate it against: the evidence is unusable, which
        # is unavailability, not absence and not disagreement.
        out["status"] = "unavailable"
        out["grade"] = WITNESS_GRADE_UNAVAILABLE
        return out
    fault = _witness_tip_fault(tip, store_id,
                               identity_string(public), public)
    if fault is not None:
        out["status"] = "invalid"
        out["grade"] = None
        out["fault"] = fault
        return out
    out["custody_class"] = "B"
    out["custody_basis"] = (
        "same-operator witness record held outside the store "
        "directory; divergence detection only — independent "
        "(class A) custody cannot be established by a local "
        "judge from a file")
    out["witness_counter"] = tip["vfc_counter"]
    out["witness_hash"] = tip["vfc_hash"]
    body = None
    try:
        with open(os.path.join(ap, VFC_FILE)) as f:
            body = json.load(f)
    except Exception:
        body = None
    if body is not None:
        out["store_counter"] = body.get("vfc_counter")
    records = {}
    entries = 0
    try:
        with open(os.path.join(ap, CHAIN_FILE)) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                entries += 1
                try:
                    e = json.loads(line)
                except Exception:
                    continue
                if e.get("kind") == "vfc" \
                        and isinstance(e.get("vfc"), dict):
                    records[e["vfc"].get("vfc_counter")] = e["vfc"]
    except Exception:
        pass
    out["entries"] = entries
    wc = tip["vfc_counter"]
    rec = records.get(wc)
    descended = rec is not None \
        and _vfc_hash(rec) == tip["vfc_hash"]
    if descended and body is not None \
            and (body.get("vfc_counter") or 0) < wc:
        descended = False
    if not descended:
        # The chain does not reach the frontier the witness
        # attests, or the checkpoint at that counter does not
        # hash to the attested hash: the rollback signature,
        # graded as disagreement.
        out["status"] = "mismatch"
        out["grade"] = WITNESS_GRADE_MISMATCH
        out["fault"] = "WITNESS_MISMATCH"
        return out
    suffix = entries - (rec["entry_seq"] + 1)
    out["coverage"] = {
        "witnessed_through_counter": wc,
        "witnessed_through_frontier_seq": rec["frontier_seq"],
        "unwitnessed_suffix": suffix,
        "full": suffix == 0}
    out["status"] = "pass"
    if suffix > WITNESS_STALE_SUFFIX:
        out["stale"] = True
        out["grade"] = WITNESS_GRADE_SCOPED
    elif supplied:
        out["grade"] = WITNESS_GRADE_SUPPLIED
    else:
        out["grade"] = WITNESS_GRADE_VALID
    return out



def _spill_record(entry) -> bytes:
    """One fixed-width fact record for a chain entry: seq,
    entry hash, payload hash, kind code, flags (bit 0: a
    payload hash is present; bit 1: encrypted), payload length,
    reserved — 81 bytes, the width the streaming verifier's
    spill measured."""
    ph = entry.get("payload_hash")
    ph_bytes = bytes.fromhex(ph) if ph else b"\x00" * 32
    flags = (1 if ph else 0) | (2 if entry.get("enc") else 0)
    plen = entry.get("payload_len") or 0
    if plen > 0xFFFFFFFF:
        plen = 0xFFFFFFFF
    return struct.pack(">Q", entry["seq"]) \
        + bytes.fromhex(entry["hash"]) + ph_bytes \
        + struct.pack(">BBI", _VFC_KIND_CODES.get(
            entry.get("kind"), 0), flags, plen) + b"\x00" * 3


def _spill_digest(path, upto_seq):
    """SHA-256 of the spill's first upto_seq records, or None
    when the file does not hold that many whole records."""
    want = upto_seq * VFC_SPILL_RECORD
    if not os.path.exists(path):
        return None
    h = hashlib.sha256()
    left = want
    with open(path, "rb") as f:
        while left > 0:
            chunk = f.read(min(1 << 20, left))
            if not chunk:
                return None
            h.update(chunk)
            left -= len(chunk)
    return h.hexdigest()


def _master_key_id(master: bytes) -> str:
    """A master key's public name: a fingerprint, never the key."""
    return hashlib.sha256(master).hexdigest()[:16]


def _scan_segment_file(path):
    """Read a segment file's record directory: ([(seq, offset,
    len)], torn_bytes). Records are [seq u64be][len u64be][bytes];
    offset names the first payload byte. A short header or a
    record running past the file end is a torn tail — the bytes
    were never sealed by any manifest and name no committed
    entry; the caller reports them as scrap."""
    records = []
    torn = 0
    size = os.path.getsize(path)
    off = 0
    with open(path, "rb") as f:
        while off < size:
            hdr = f.read(16)
            if len(hdr) < 16:
                torn = size - off
                break
            seq, ln = struct.unpack(">QQ", hdr)
            if ln > size - off - 16:
                torn = size - off
                break
            records.append((seq, off + 16, ln))
            f.seek(ln, 1)
            off += 16 + ln
    return records, torn


# ---------------------------------------------------------------- scanning

class Scan:
    """The result of reading chain.jsonl exactly as it lies on disk.

    entries    — the committed prefix: complete, hash-valid entries
    torn_tail  — None, or {offset, bytes} for the uncommitted bytes
                 after the last complete line (never committed)
    mid_fault  — None, or {seq, code, message} when a COMPLETE line
                 inside the chain fails to parse or hash-check. That
                 is not a tear; it is tampering or corruption, and it
                 is never truncated away by anyone.
    unsealed_batch — None, or {batch, entries} when the committed
                 prefix ends mid-batch: those complete-looking lines
                 never sealed as a batch, so by the batch rule they
                 were never committed, and they ride in torn_tail.
    from_checkpoint — None, or the covers_seq of the checkpoint the
                 entries were loaded from (fast open only).
    """

    def __init__(self):
        self.entries = []
        self.torn_tail = None
        self.mid_fault = None
        self.unsealed_batch = None
        self.from_checkpoint = None


def _scan_lines(lines, tail, first_seq, first_prev, base_offset):
    """Scan complete chain lines starting at first_seq/first_prev.
    Shared by the full scan and the checkpoint fast path (which scans
    only the lines after a checkpoint)."""
    scan = Scan()
    prev = first_prev
    offset = base_offset
    complete_bytes = base_offset + sum(len(l) + 1 for l in lines)
    batch_start = None        # (entries_index, offset, batch_id)
    for j, line in enumerate(lines):
        seq = first_seq + j
        line_offset = offset
        try:
            entry = json.loads(line.decode("utf-8"))
        except Exception:
            scan.mid_fault = {"seq": seq, "code": "UNPARSEABLE_LINE",
                              "message": "line %d does not parse" % seq}
            return scan
        if entry.get("seq") != seq:
            scan.mid_fault = {"seq": seq, "code": "SEQ_MISMATCH",
                              "message": "line %d claims seq %r"
                                         % (seq, entry.get("seq"))}
            return scan
        if entry.get("prev") != prev:
            scan.mid_fault = {"seq": seq, "code": "PREV_MISMATCH",
                              "message": "entry %d does not link to entry %d"
                                         % (seq, seq - 1)}
            return scan
        if _entry_hash(entry) != entry.get("hash"):
            scan.mid_fault = {"seq": seq, "code": "HASH_MISMATCH",
                              "message": "entry %d's contents do not match "
                                         "its sealed hash" % seq}
            return scan
        batch = entry.get("batch")
        if batch_start is not None and batch != batch_start[2]:
            scan.mid_fault = {"seq": seq, "code": "BATCH_UNTERMINATED",
                              "message": "batch %r begun at entry %d is "
                                         "interrupted by entry %d before "
                                         "its end marker"
                                         % (batch_start[2],
                                            batch_start[0] + first_seq, seq)}
            return scan
        if batch is not None and batch_start is None:
            batch_start = (len(scan.entries), line_offset, batch)
        if "batch_count" in entry:
            if batch_start is None:
                scan.mid_fault = {"seq": seq,
                                  "code": "BATCH_COUNT_ORPHAN",
                                  "message": "entry %d carries a batch "
                                             "end marker with no batch "
                                             "open" % seq}
                return scan
            run_len = len(scan.entries) - batch_start[0] + 1
            if entry["batch_count"] != run_len:
                scan.mid_fault = {"seq": seq,
                                  "code": "BATCH_COUNT_MISMATCH",
                                  "message": "batch %r ends at entry %d "
                                             "claiming %d entries; %d "
                                             "are chained"
                                             % (batch, seq,
                                                entry["batch_count"],
                                                run_len)}
                return scan
            batch_start = None
        prev = entry["hash"]
        scan.entries.append(entry)
        offset += len(line) + 1
    if batch_start is not None:
        # A batch whose end marker never sealed was never committed.
        # Its lines are uncommitted scrap, exactly like a torn tail:
        # the committed prefix ends where the batch began.
        idx, off, batch = batch_start
        n_unsealed = len(scan.entries) - idx
        scan.entries = scan.entries[:idx]
        scan.unsealed_batch = {"batch": batch, "entries": n_unsealed}
        scan.torn_tail = {"offset": off,
                          "bytes": complete_bytes - off + len(tail)}
        return scan
    if tail:
        scan.torn_tail = {"offset": offset, "bytes": len(tail)}
    return scan


def _split_raw(raw):
    if not raw:
        return [], b""
    if raw.endswith(b"\n"):
        complete, tail = raw, b""
    else:
        cut = raw.rfind(b"\n")
        complete, tail = (raw[:cut + 1], raw[cut + 1:]) \
            if cut >= 0 else (b"", raw)
    lines = complete.split(b"\n")[:-1] if complete else []
    return lines, tail


def _scan_chain(chain_path) -> Scan:
    if not os.path.exists(chain_path):
        return Scan()
    with open(chain_path, "rb") as f:
        raw = f.read()
    if not raw:
        return Scan()
    lines, tail = _split_raw(raw)
    return _scan_lines(lines, tail, 1, GENESIS, 0)


def _snapshot_bytes(entries, covers_seq):
    body = {"covers_seq": covers_seq,
            "entries": [{k: v for k, v in e.items() if k != "position"}
                        for e in entries]}
    return json.dumps(body, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _scan_chain_fast(chain_path, store_path):
    """Fast open: start from the latest valid checkpoint.

    Returns a Scan, or None to fall back to the full scan (which is
    always the final judge). Trust shape, stated plainly: entries at
    or before the checkpoint are attested by the checkpoint entry —
    its sealed hash over the snapshot bytes, which are themselves
    hash-checked — and entries after it are fully scanned and
    link-checked from the checkpoint's own hash. Full verify()
    never uses this path; it recomputes every snapshot from the
    real entries."""
    if not os.path.exists(chain_path):
        return None
    with open(chain_path, "rb") as f:
        raw = f.read()
    if not raw:
        return None
    lines, tail = _split_raw(raw)
    for idx in range(len(lines) - 1, -1, -1):
        if b'"kind":"checkpoint"' not in lines[idx]:
            continue
        try:
            entry = json.loads(lines[idx].decode("utf-8"))
        except Exception:
            return None
        if entry.get("kind") != "checkpoint":
            continue
        if entry.get("seq") != idx + 1:
            return None
        if _entry_hash(entry) != entry.get("hash"):
            return None
        if entry.get("covers_seq") != entry["seq"] - 1:
            return None
        snap_path = os.path.join(store_path, CHECKPOINT_DIR,
                                 str(entry["seq"]))
        if not os.path.exists(snap_path):
            return None
        with open(snap_path, "rb") as f:
            snap_raw = f.read()
        if _sha256(snap_raw) != entry.get("snapshot_hash"):
            return None
        try:
            snap = json.loads(snap_raw.decode("utf-8"))
        except Exception:
            return None
        snap_entries = snap.get("entries")
        if snap.get("covers_seq") != entry["covers_seq"] \
                or not isinstance(snap_entries, list) \
                or len(snap_entries) != entry["covers_seq"]:
            return None
        if entry["covers_seq"] > 0 and \
                snap_entries[-1].get("hash") != entry.get("prev"):
            return None
        if entry["covers_seq"] == 0 and entry.get("prev") != GENESIS:
            return None
        base_offset = sum(len(l) + 1 for l in lines[:idx + 1])
        scan = _scan_lines(lines[idx + 1:], tail, entry["seq"] + 1,
                           entry["hash"], base_offset)
        # The checkpoint entry itself belongs to the chain: the
        # snapshot covers what came before it, the tail scan covers
        # what came after.
        scan.entries = snap_entries + [entry] + scan.entries
        scan.from_checkpoint = entry["covers_seq"]
        return scan
    return None


# ---------------------------------------------------------------- the store

# ------------------------------------------------------- the query layer
# v4: STRATA asks, not just stores. A query is a plain dict (JSON-
# shaped, so it can be sealed into the chain verbatim):
#
#   {"keys": ["deal/1", ...]}          one key scope, or
#   {"key_prefix": "deal/"}            every key under a prefix, or
#   {"all_keys": true}                 every keyed record, or
#   {"stream": "payments"}             one stream, or
#   {"streams": ["a", "b"]}            several streams
#   "where": [{"field": "amount", "op": "ge", "value": 100}, ...]
#   "seq": [lo, hi]   "ts": [lo, hi]   entry windows (either end open)
#   "as_of_seq": N    "as_of_ts": T    the world at that moment
#   "versions": "current" (default) | "all"     (key scopes only)
#   "aggregate": {"op": "count"} |
#                {"op": "sum"|"min"|"max", "field": "amount"}
#   "values": true (default) | false   false returns references only
#
# The semantics are the store's own, extended — never a second
# model. "Current" means current within the horizon and window the
# query names. A record's status is judged AT the horizon from
# chain facts alone (an expiry sealed after the horizon does not
# reach back and kill the record then); its VALUE is read from
# today's disk, so a record that was live at the horizon but has
# since been expired or compacted is reported in the result's
# `unretrievable` — provable then, departed now, and never
# silently dropped from the count. Field predicates judge payloads
# that parse as JSON objects; anything else is counted `opaque`,
# in the open. See DESIGN.md (v4) for the full statement.

_QUERY_OPS = ("eq", "ne", "lt", "le", "gt", "ge")
_QUERY_SCOPES = ("keys", "key_prefix", "all_keys", "stream",
                 "streams")


def _is_num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _json_eq(a, b):
    """JSON equality: numbers compare numerically; a bool is only
    ever equal to a bool (JSON true is not the number 1)."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if _is_num(a) and _is_num(b):
        return a == b
    if type(a) is not type(b):
        return False
    return a == b


def _pred_holds(obj, pred):
    """One predicate against one parsed JSON object. A missing
    field fails (the record was judged; it does not match), and a
    range comparison across incomparable types fails — a
    predicate never errors out of a query, and never guesses."""
    if pred["field"] not in obj:
        return False
    v = obj[pred["field"]]
    t = pred["value"]
    op = pred["op"]
    if op == "eq":
        return _json_eq(v, t)
    if op == "ne":
        return not _json_eq(v, t)
    if not ((_is_num(v) and _is_num(t))
            or (isinstance(v, str) and isinstance(t, str))):
        return False
    if op == "lt":
        return v < t
    if op == "le":
        return v <= t
    if op == "gt":
        return v > t
    return v >= t


def _normalize_query(q):
    """Validate a query dict and return its canonical form — the
    form that is sealed into receipts and views, so what was asked
    is exactly what is attested. Malformed questions fault by
    name; there is no silent fixing of a question."""
    if not isinstance(q, dict):
        raise Fault("BAD_QUERY", "a query is a record (dict), got %s"
                    % type(q).__name__)
    known = set(_QUERY_SCOPES) | {"where", "seq", "ts", "as_of_seq",
                                  "as_of_ts", "versions",
                                  "aggregate", "values", "join",
                                  "group_by"}
    unknown = sorted(set(q) - known)
    if unknown:
        raise Fault("BAD_QUERY", "unknown query fields: %s"
                    % ", ".join(unknown))
    scopes = [f for f in _QUERY_SCOPES if f in q]
    if len(scopes) != 1:
        raise Fault("BAD_QUERY",
                    "a query names exactly one scope (%s); got %d"
                    % (", ".join(_QUERY_SCOPES), len(scopes)))
    nq = {"keys": None, "key_prefix": None, "all_keys": False,
          "streams": None, "where": [], "seq": [None, None],
          "ts": [None, None], "as_of_seq": None, "as_of_ts": None,
          "versions": "current", "aggregate": None, "values": True,
          "join": None, "group_by": None}
    scope = scopes[0]
    if scope == "keys":
        ks = q["keys"]
        if not isinstance(ks, list) or not ks \
                or not all(isinstance(k, str) for k in ks):
            raise Fault("BAD_QUERY",
                        "'keys' is a non-empty list of key names")
        nq["keys"] = list(dict.fromkeys(ks))
    elif scope == "key_prefix":
        if not isinstance(q["key_prefix"], str):
            raise Fault("BAD_QUERY", "'key_prefix' is a string")
        nq["key_prefix"] = q["key_prefix"]
    elif scope == "all_keys":
        if q["all_keys"] is not True:
            raise Fault("BAD_QUERY", "'all_keys' is true or absent")
        nq["all_keys"] = True
    elif scope == "stream":
        if not isinstance(q["stream"], str):
            raise Fault("BAD_QUERY", "'stream' is a stream name")
        nq["streams"] = [q["stream"]]
    else:
        ss = q["streams"]
        if not isinstance(ss, list) or not ss \
                or not all(isinstance(s, str) for s in ss):
            raise Fault("BAD_QUERY",
                        "'streams' is a non-empty list of names")
        nq["streams"] = list(dict.fromkeys(ss))
    family = "keys" if nq["streams"] is None else "stream"
    for p in q.get("where", []):
        if not isinstance(p, dict) \
                or set(p) != {"field", "op", "value"} \
                or not isinstance(p["field"], str) \
                or p["op"] not in _QUERY_OPS:
            raise Fault("BAD_QUERY",
                        "a predicate is {field, op, value} with op "
                        "one of %s; got %r"
                        % (", ".join(_QUERY_OPS), p))
        if isinstance(p["value"], (dict, list)):
            raise Fault("BAD_QUERY",
                        "predicate values are JSON scalars (text, "
                        "number, bool, null); got %r" % (p["value"],))
        nq["where"].append({"field": p["field"], "op": p["op"],
                            "value": p["value"]})
    for fname in ("seq", "ts"):
        if fname in q:
            w = q[fname]
            if not isinstance(w, list) or len(w) != 2 \
                    or not all(x is None or _is_num(x) for x in w):
                raise Fault("BAD_QUERY",
                            "%r window is [lo, hi], either end null "
                            "or a number" % fname)
            if fname == "seq" and not all(
                    x is None or (isinstance(x, int)
                                  and not isinstance(x, bool))
                    for x in w):
                raise Fault("BAD_QUERY",
                            "'seq' window bounds are whole numbers")
            nq[fname] = [w[0], w[1]]
    if "as_of_seq" in q and "as_of_ts" in q:
        raise Fault("BAD_QUERY",
                    "as_of_seq and as_of_ts are two names for one "
                    "moment; a query takes one")
    if "as_of_seq" in q:
        if not isinstance(q["as_of_seq"], int) \
                or isinstance(q["as_of_seq"], bool) \
                or q["as_of_seq"] < 0:
            raise Fault("BAD_QUERY",
                        "'as_of_seq' is a chain position, 0 or more")
        nq["as_of_seq"] = q["as_of_seq"]
    if "as_of_ts" in q:
        if not _is_num(q["as_of_ts"]):
            raise Fault("BAD_QUERY", "'as_of_ts' is a timestamp")
        nq["as_of_ts"] = q["as_of_ts"]
    if "versions" in q:
        if q["versions"] not in ("current", "all"):
            raise Fault("BAD_QUERY",
                        "'versions' is 'current' or 'all'")
        if family == "stream" and q["versions"] != "current":
            raise Fault("BAD_QUERY",
                        "'versions' belongs to keyed records; a "
                        "stream is a sequence and has no versions")
        nq["versions"] = q["versions"]
    if "aggregate" in q and q["aggregate"] is not None:
        a = q["aggregate"]
        if not isinstance(a, dict) or a.get("op") not in (
                "count", "sum", "min", "max"):
            raise Fault("BAD_QUERY",
                        "an aggregate is {op: count} or {op: "
                        "sum|min|max, field: name}; got %r" % (a,))
        if a["op"] == "count":
            if set(a) != {"op"}:
                raise Fault("BAD_QUERY",
                            "a count aggregate is just {op: count}")
            nq["aggregate"] = {"op": "count", "field": None}
        else:
            if set(a) != {"op", "field"} \
                    or not isinstance(a["field"], str):
                raise Fault("BAD_QUERY",
                            "a %s aggregate names the field it "
                            "judges" % a["op"])
            nq["aggregate"] = {"op": a["op"], "field": a["field"]}
    if "values" in q:
        if not isinstance(q["values"], bool):
            raise Fault("BAD_QUERY", "'values' is true or false")
        nq["values"] = q["values"]
    if "group_by" in q and q["group_by"] is not None:
        if not isinstance(q["group_by"], str) \
                or not q["group_by"]:
            raise Fault("BAD_QUERY",
                        "'group_by' is the name of the field "
                        "groups form over")
        if nq["aggregate"] is None:
            raise Fault("BAD_QUERY",
                        "'group_by' groups an aggregate: name "
                        "the aggregate the groups compute")
        nq["group_by"] = q["group_by"]
    if "join" in q and q["join"] is not None:
        # v7: joins + grouped asks (DESIGN v7). The join block
        # names the RIGHT side as a full sub-ask — its own
        # scope, predicates, windows, versions and as-of — plus
        # the equality fields and the kind. Nesting is bounded
        # at exactly this one level, by name: the side may not
        # itself join, group or aggregate, and a join may not
        # carry an aggregate or a group_by of its own.
        if nq["aggregate"] is not None or nq["group_by"] is not None:
            raise Fault("BAD_QUERY",
                        "a join carries no aggregate or group_by "
                        "of its own in v7 (aggregate the grouped "
                        "single-scope ask, or join alone — the "
                        "combination is a named deferral)")
        j = q["join"]
        if not isinstance(j, dict) \
                or set(j) != {"side", "on", "kind"}:
            raise Fault("BAD_QUERY",
                        "a join is {side, on, kind}: the right "
                        "side as a sub-ask, the equality fields, "
                        "and the kind; got %r" % (j,))
        if j["kind"] not in ("inner", "left"):
            raise Fault("BAD_QUERY",
                        "join 'kind' is 'inner' or 'left' in v7 "
                        "('right'/'full' are named deferrals); "
                        "got %r" % (j["kind"],))
        on = j["on"]
        if not isinstance(on, list) or len(on) != 2 \
                or not all(isinstance(f, str) and f for f in on):
            raise Fault("BAD_QUERY",
                        "join 'on' is [left field, right field] "
                        "— one named field per side")
        side = j["side"]
        if not isinstance(side, dict):
            raise Fault("BAD_QUERY",
                        "join 'side' is a query record — the "
                        "right side as a sub-ask")
        for banned in ("join", "group_by", "aggregate"):
            if banned in side:
                raise Fault("BAD_QUERY",
                            "a join side may not carry %r in v7: "
                            "nesting is bounded at one level — a "
                            "filtered sub-ask — and deeper nesting "
                            "is refused by name (DESIGN v7)"
                            % banned)
        nq["join"] = {"side": _normalize_query(side),
                      "on": [on[0], on[1]], "kind": j["kind"]}
    return nq


# ------------------------------------------------------------------
# v8 — the SQL front door (DESIGN v8): a pure translator from SQL
# text to (normalized ask, presentation). It reads no store state
# and no clock; the same text yields the same canonical ask in
# any process, or two seals of one SQL question could attest two
# different questions. Everything outside the declared subset
# faults BEFORE any execution: SQL_REFUSED naming the construct,
# SQL_PARSE for text not shaped like the subset at all.

_SQL_WRITES = ("INSERT", "UPDATE", "DELETE", "DROP", "CREATE",
               "ALTER", "TRUNCATE", "GRANT", "REVOKE", "REPLACE")

# Constructs the door refuses BY NAME wherever they appear
# outside their (nonexistent or single) place in the grammar.
_SQL_NAMED = {
    "OR": "predicates combine with AND only in the subset",
    "HAVING": "HAVING filters groups after aggregation; the "
              "subset filters records with WHERE, before",
    "DISTINCT": "DISTINCT deduplicates rows; a STRATA answer "
                "is the matched set itself",
    "UNION": "set operations combine statements; the door "
             "takes one statement",
    "INTERSECT": "set operations combine statements; the door "
                 "takes one statement",
    "EXCEPT": "set operations combine statements; the door "
              "takes one statement",
    "IN": "IN (...) tests membership in a list; the subset "
          "compares a field to one literal",
    "LIKE": "LIKE is pattern matching; the subset's "
            "comparisons are the six ask operators",
    "BETWEEN": "BETWEEN is two comparisons; write them with "
               "AND",
    "IS": "IS [NOT] NULL tests absence as a value; STRATA "
          "judges a missing field as no-match under every "
          "predicate, and absence is not a value the door "
          "can attest",
    "RIGHT": "RIGHT JOIN is outside the subset — v7 carries "
             "inner and left joins",
    "FULL": "FULL JOIN is outside the subset — v7 carries "
            "inner and left joins",
    "CROSS": "CROSS JOIN is outside the subset — v7 carries "
             "inner and left joins on one equality",
    "NATURAL": "NATURAL JOIN infers its fields; the subset's "
               "ON names both fields",
    "USING": "USING infers its fields from names; the "
             "subset's ON names both fields",
    "OFFSET": "OFFSET skips rows positionally; LIMIT is the "
              "subset's slice",
    "WITH": "WITH names a subquery; subqueries are outside "
            "the subset in every position",
    "SELECT": "a SELECT inside a statement is a subquery; "
              "subqueries are outside the subset in every "
              "position",
    "CASE": "CASE expressions are outside the subset",
    "JOIN": "a second JOIN is refused by name: one JOIN per "
            "statement in the subset — compose statements "
            "as ask composes questions",
    "EXISTS": "EXISTS is a subquery test; subqueries are "
              "outside the subset",
    "FETCH": "FETCH is outside the subset; LIMIT is the "
             "subset's slice",
    "WINDOW": "window functions are outside the subset",
    "OVER": "window functions are outside the subset",
}

# Words that may legitimately follow a collection name (a
# clause is beginning); any other identifier there is an alias.
_SQL_CLAUSE_WORDS = frozenset({
    "FOR", "JOIN", "INNER", "LEFT", "RIGHT", "FULL", "CROSS",
    "WHERE", "GROUP", "ORDER", "LIMIT", "ON", "AND", "OR",
    "ASC", "DESC", "OUTER", "HAVING", "UNION", "OFFSET"})

_SQL_OPS = {"=": "eq", "!=": "ne", "<>": "ne", "<": "lt",
            "<=": "le", ">": "gt", ">=": "ge"}


def _sql_tokenize(text):
    if not isinstance(text, str):
        raise Fault("SQL_PARSE",
                    "a SQL statement is text, got %s"
                    % type(text).__name__)
    toks = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c.isspace():
            i += 1
            continue
        if c == "'":
            j = i + 1
            buf = []
            while True:
                if j >= n:
                    raise Fault("SQL_PARSE",
                                "unterminated string literal")
                if text[j] == "'":
                    if j + 1 < n and text[j + 1] == "'":
                        buf.append("'")
                        j += 2
                        continue
                    j += 1
                    break
                buf.append(text[j])
                j += 1
            toks.append(("STR", "".join(buf)))
            i = j
            continue
        if c.isdigit():
            j = i
            while j < n and text[j].isdigit():
                j += 1
            is_float = False
            if j < n and text[j] == "." and j + 1 < n \
                    and text[j + 1].isdigit():
                is_float = True
                j += 1
                while j < n and text[j].isdigit():
                    j += 1
            raw = text[i:j]
            toks.append(("NUM", float(raw) if is_float
                         else int(raw)))
            i = j
            continue
        if c.isalpha() or c == "_":
            j = i
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            toks.append(("IDENT", text[i:j]))
            i = j
            continue
        two = text[i:i + 2]
        if two in ("<=", ">=", "<>", "!="):
            toks.append(("OP", two))
            i += 2
            continue
        if c in "=<>":
            toks.append(("OP", c))
            i += 1
            continue
        if c in "(),.*;":
            toks.append((c, c))
            i += 1
            continue
        if c == "-":
            toks.append(("MINUS", c))
            i += 1
            continue
        raise Fault("SQL_PARSE",
                    "character %r is not in the SQL subset's "
                    "alphabet" % c)
    toks.append(("EOF", None))
    return toks


class _SqlDoor:
    """A cursor over one statement's tokens. Every refusal is
    raised here or in _sql_translate — before the store is
    consulted at all."""

    def __init__(self, text):
        self.toks = _sql_tokenize(text)
        self.i = 0

    def peek(self, ahead=0):
        return self.toks[min(self.i + ahead, len(self.toks) - 1)]

    def pop(self):
        t = self.toks[self.i]
        self.i += 1
        return t

    def at_kw(self, *words):
        k, v = self.peek()
        return k == "IDENT" and v.upper() in words

    def eat_kw(self, word):
        if self.at_kw(word):
            self.pop()
            return True
        return False

    def unexpected(self, what):
        k, v = self.peek()
        if k == "IDENT" and v.upper() in _SQL_NAMED:
            raise Fault("SQL_REFUSED",
                        "%s is refused by name: %s (DESIGN v8)"
                        % (v.upper(), _SQL_NAMED[v.upper()]))
        raise Fault("SQL_PARSE",
                    "%s; found %s"
                    % (what, "end of statement" if k == "EOF"
                       else repr(v)))

    def expect_kw(self, word, what=None):
        if not self.eat_kw(word):
            self.unexpected(what or ("expected %s" % word))

    def fieldref(self, what="a field name"):
        k, v = self.pop()
        if k != "IDENT":
            raise Fault("SQL_PARSE",
                        "expected %s, found %r" % (what, v))
        if self.peek()[0] == ".":
            self.pop()
            k2, v2 = self.pop()
            if k2 != "IDENT":
                raise Fault("SQL_PARSE",
                            "expected a field name after '.', "
                            "found %r" % (v2,))
            return (v, v2)
        return (None, v)

    def qfield(self, what):
        qual, name = self.fieldref(what)
        if qual is None:
            raise Fault(
                "SQL_REFUSED",
                "%s names its fields qualified by collection "
                "(deal.user_id = user.id), so the door never "
                "guesses which side a field belongs to "
                "(DESIGN v8)" % what)
        return (qual, name)

    def collection(self, what):
        k, v = self.peek()
        if k == "(":
            raise Fault("SQL_REFUSED",
                        "a subquery in %s is refused by name: "
                        "subqueries are outside the subset in "
                        "every position (DESIGN v8)" % what)
        if k != "IDENT":
            self.unexpected("expected a collection name in %s"
                            % what)
        self.pop()
        k2, v2 = self.peek()
        if k2 == "IDENT" and v2.upper() not in _SQL_CLAUSE_WORDS:
            raise Fault("SQL_REFUSED",
                        "table aliases are refused by name: "
                        "%r after collection %r is an alias, "
                        "and the subset names collections in "
                        "full (DESIGN v8)" % (v2, v))
        return v

    def temporal(self):
        """FOR SYSTEM_TIME AS OF <number> — SQL:2011's own
        temporal clause. A whole number is a chain position;
        a decimal is a timestamp (declared in DESIGN v8)."""
        if not self.at_kw("FOR"):
            return {}
        self.pop()
        self.expect_kw("SYSTEM_TIME")
        self.expect_kw("AS")
        self.expect_kw("OF")
        neg = False
        if self.peek()[0] == "MINUS":
            self.pop()
            neg = True
        k, v = self.pop()
        if k != "NUM":
            raise Fault("SQL_PARSE",
                        "FOR SYSTEM_TIME AS OF takes a number "
                        "(a whole number is a chain position, "
                        "a decimal a timestamp); found %r" % (v,))
        if neg:
            v = -v
        if isinstance(v, int):
            if v < 0:
                raise Fault("SQL_PARSE",
                            "a chain position is 0 or more; "
                            "got %d" % v)
            return {"as_of_seq": v}
        return {"as_of_ts": v}

    def literal(self):
        if self.peek()[0] == "MINUS":
            self.pop()
            k, v = self.pop()
            if k != "NUM":
                raise Fault("SQL_PARSE",
                            "expected a number after '-'; "
                            "found %r" % (v,))
            return -v
        k, v = self.pop()
        if k in ("STR", "NUM"):
            return v
        if k == "IDENT":
            u = v.upper()
            if u == "TRUE":
                return True
            if u == "FALSE":
                return False
            if u == "NULL":
                return None
            if u in _SQL_NAMED:
                raise Fault("SQL_REFUSED",
                            "%s is refused by name: %s "
                            "(DESIGN v8)" % (u, _SQL_NAMED[u]))
            raise Fault("SQL_REFUSED",
                        "a predicate compares a field to a "
                        "literal; %r is not a literal — "
                        "field-to-field comparisons are "
                        "outside the subset (DESIGN v8)" % v)
        raise Fault("SQL_PARSE",
                    "expected a literal (string, number, TRUE, "
                    "FALSE, NULL); found %r" % (v,))

    def predicate(self):
        if self.peek()[0] == "(":
            raise Fault("SQL_REFUSED",
                        "parenthesized predicate groups are "
                        "refused by name: AND is flat in the "
                        "subset, and nothing is re-bracketed "
                        "(DESIGN v8)")
        fr = self.fieldref("a predicate field")
        if self.at_kw("IS", "IN", "LIKE", "BETWEEN"):
            self.unexpected("a comparison operator")
        k, v = self.pop()
        if k != "OP":
            self.unexpected(
                "a comparison operator (=, !=, <, <=, >, >=)")
        op = _SQL_OPS[v]
        val = self.literal()
        if val is None and op not in ("eq", "ne"):
            raise Fault("SQL_REFUSED",
                        "a range comparison against NULL is "
                        "refused by name: ask would judge it "
                        "false for every record, and the door "
                        "says so instead (DESIGN v8)")
        return (fr, op, val)

    def predicates(self):
        out = [self.predicate()]
        while True:
            if self.eat_kw("AND"):
                out.append(self.predicate())
                continue
            if self.at_kw("OR"):
                self.unexpected("AND, or the end of WHERE")
            return out

    def select_item(self):
        k, v = self.peek()
        if k == "(":
            raise Fault("SQL_REFUSED",
                        "a subquery in the select list is "
                        "refused by name: subqueries are "
                        "outside the subset in every position "
                        "(DESIGN v8)")
        if k == "IDENT" and self.peek(1)[0] == "(":
            name = v.upper()
            if name == "AVG":
                raise Fault("SQL_REFUSED",
                            "AVG is refused by name: ask "
                            "carries COUNT, SUM, MIN and MAX, "
                            "and the door does not approximate "
                            "an aggregate it cannot carry "
                            "(DESIGN v8)")
            if name not in ("COUNT", "SUM", "MIN", "MAX"):
                raise Fault("SQL_REFUSED",
                            "%s(...) is refused by name: the "
                            "subset's only functions are the "
                            "aggregates COUNT(*), SUM, MIN, "
                            "MAX (DESIGN v8)" % name)
            self.pop()
            self.pop()
            if name == "COUNT":
                if self.peek()[0] != "*":
                    raise Fault(
                        "SQL_REFUSED",
                        "COUNT(field) is refused by name: in "
                        "SQL it counts non-null values, a "
                        "different number from ask's "
                        "matched-record count — COUNT(*) is "
                        "the faithful spelling (DESIGN v8)")
                self.pop()
                agg = ("agg", "count", None, None)
            else:
                qual, fname = self.fieldref(
                    "the %s field" % name)
                agg = ("agg", name.lower(), qual, fname)
            if self.pop()[0] != ")":
                raise Fault("SQL_PARSE",
                            "expected ')' to close %s(" % name)
            return agg
        qual, fname = self.fieldref("a select field")
        return ("field", qual, fname)

    def join_clause(self, from_coll):
        if self.at_kw("RIGHT", "FULL", "CROSS"):
            self.unexpected("a JOIN")
        kind = "inner"
        if self.eat_kw("LEFT"):
            self.eat_kw("OUTER")
            kind = "left"
        else:
            self.eat_kw("INNER")
        self.expect_kw("JOIN")
        coll = self.collection("JOIN")
        asof = self.temporal()
        self.expect_kw("ON")
        a = self.qfield("ON")
        k, v = self.pop()
        if k != "OP" or v != "=":
            raise Fault("SQL_REFUSED",
                        "ON is one equality in the subset; "
                        "found %r where '=' belongs "
                        "(DESIGN v8)" % (v,))
        b = self.qfield("ON")
        if a[0] == b[0]:
            raise Fault("SQL_REFUSED",
                        "ON names one field from each "
                        "collection; both fields here belong "
                        "to %r (DESIGN v8)" % (a[0],))
        if {a[0], b[0]} != {from_coll, coll}:
            raise Fault("SQL_REFUSED",
                        "ON qualifies its fields with the "
                        "statement's collections (%r and %r); "
                        "found %r and %r (DESIGN v8)"
                        % (from_coll, coll, a[0], b[0]))
        on = [a[1], b[1]] if a[0] == from_coll else [b[1], a[1]]
        return {"coll": coll, "asof": asof, "on": on,
                "kind": kind}


def _sql_translate(text):
    """Translate one SQL statement to (normalized ask,
    presentation). Pure: no store, no clock, no locale. The
    presentation is the SELECT field list, ORDER BY and LIMIT
    — the SQL layer's shaping of the returned rows, never part
    of the canonical ask and never sealed (DESIGN v8)."""
    p = _SqlDoor(text)
    k, v = p.peek()
    if k == "IDENT" and v.upper() in _SQL_WRITES:
        raise Fault("SQL_REFUSED",
                    "%s is refused by name: the SQL door is "
                    "read-only — STRATA's writes are puts and "
                    "appends through its own surface, and "
                    "in-place mutation stays out permanently, "
                    "SQL or no SQL (DESIGN v8)" % v.upper())
    p.expect_kw("SELECT",
                "SELECT (the door carries one read-only SELECT)")
    if p.at_kw("DISTINCT"):
        p.unexpected("a select list")
    # ---- select list
    select_star = False
    items = []
    if p.peek()[0] == "*":
        p.pop()
        select_star = True
    else:
        while True:
            items.append(p.select_item())
            if p.peek()[0] == ",":
                p.pop()
                continue
            break
    aggs = [it for it in items if it[0] == "agg"]
    fields = [it for it in items if it[0] == "field"]
    if len(aggs) > 1:
        raise Fault("SQL_REFUSED",
                    "one aggregate per statement in the "
                    "subset; found %d (DESIGN v8)" % len(aggs))
    agg = aggs[0] if aggs else None
    # ---- FROM + temporal
    p.expect_kw("FROM")
    from_coll = p.collection("FROM")
    raw = {"key_prefix": from_coll + "/"}
    raw.update(p.temporal())
    # ---- JOIN (at most one)
    join = None
    if p.at_kw("JOIN", "INNER", "LEFT", "RIGHT", "FULL",
               "CROSS"):
        join = p.join_clause(from_coll)
        if p.at_kw("JOIN", "INNER", "LEFT", "RIGHT", "FULL",
                   "CROSS"):
            p.unexpected("WHERE, GROUP BY, ORDER BY, LIMIT "
                         "or the end of the statement")
    # ---- WHERE
    preds = []
    if p.eat_kw("WHERE"):
        preds = p.predicates()
    # ---- GROUP BY
    group_field = None
    if p.at_kw("GROUP"):
        p.pop()
        p.expect_kw("BY")
        group_field = p.fieldref("the GROUP BY field")
    # ---- ORDER BY
    order = None
    if p.at_kw("ORDER"):
        p.pop()
        p.expect_kw("BY")
        ofr = p.fieldref("the ORDER BY field")
        desc = False
        if p.eat_kw("DESC"):
            desc = True
        else:
            p.eat_kw("ASC")
        order = (ofr, desc)
    # ---- LIMIT
    limit = None
    if p.eat_kw("LIMIT"):
        k2, v2 = p.pop()
        if k2 != "NUM" or not isinstance(v2, int) or v2 < 0:
            raise Fault("SQL_PARSE",
                        "LIMIT takes a non-negative whole "
                        "number; found %r" % (v2,))
        limit = v2
    if p.peek()[0] == ";":
        p.pop()
    if p.peek()[0] != "EOF":
        p.unexpected("end of statement")

    # ---- assembly: fields judged against the statement's
    # collections, then the canonical ask is normalized by
    # ask's own judge, exactly as a hand-written ask is.
    def side_of(qual, what):
        if join is None:
            if qual is not None and qual != from_coll:
                raise Fault("SQL_REFUSED",
                            "%s names collection %r; the "
                            "statement reads %r (DESIGN v8)"
                            % (what, qual, from_coll))
            return "self"
        if qual is None:
            return None
        if qual == from_coll:
            return "left"
        if qual == join["coll"]:
            return "right"
        raise Fault("SQL_REFUSED",
                    "%s names collection %r; the statement "
                    "reads %r and %r (DESIGN v8)"
                    % (what, qual, from_coll, join["coll"]))

    left_where, right_where = [], []
    for (qual, fname), op, val in preds:
        pred = {"field": fname, "op": op, "value": val}
        if join is None:
            side_of(qual, "a WHERE field")
            left_where.append(pred)
        else:
            if qual is None:
                raise Fault(
                    "SQL_REFUSED",
                    "WHERE field %r is unqualified in a join "
                    "statement — qualify it (%s.%s or %s.%s) "
                    "so the door never guesses which side it "
                    "judges (DESIGN v8)"
                    % (fname, from_coll, fname,
                       join["coll"], fname))
            (left_where if qual == from_coll
             else right_where).append(pred)
    if left_where:
        raw["where"] = left_where
    if join is not None:
        if agg is not None:
            raise Fault("SQL_REFUSED",
                        "an aggregate over a JOIN is refused "
                        "by name: v7 carries joins and "
                        "aggregates separately, and their "
                        "combination is a named deferral "
                        "(DESIGN v7, v8)")
        if group_field is not None:
            raise Fault("SQL_REFUSED",
                        "GROUP BY over a JOIN is refused by "
                        "name: v7's named deferral, unchanged "
                        "through the door (DESIGN v7, v8)")
        side = {"key_prefix": join["coll"] + "/"}
        side.update(join["asof"])
        if right_where:
            side["where"] = right_where
        raw["join"] = {"side": side, "on": join["on"],
                       "kind": join["kind"]}
    if group_field is not None:
        gqual, gname = group_field
        if join is not None:
            raise Fault("SQL_REFUSED",
                        "GROUP BY over a JOIN is refused by "
                        "name (DESIGN v7, v8)")
        side_of(gqual, "the GROUP BY field")
        if agg is None:
            raise Fault("SQL_REFUSED",
                        "GROUP BY groups an aggregate: the "
                        "select list must name the group field "
                        "and one aggregate (DESIGN v8)")
        if select_star:
            raise Fault("SQL_REFUSED",
                        "a grouped statement selects its "
                        "group field and its aggregate, not * "
                        "(DESIGN v8)")
        if len(fields) != 1 or fields[0][2] != gname \
                or side_of(fields[0][1],
                           "the grouped select field") != "self":
            raise Fault("SQL_REFUSED",
                        "a grouped statement's select list "
                        "is its group field (%r) and its one "
                        "aggregate (DESIGN v8)" % gname)
        raw["group_by"] = gname
    if agg is not None:
        if agg[1] != "count":
            side_of(agg[2], "the %s field" % agg[1].upper())
            raw["aggregate"] = {"op": agg[1], "field": agg[3]}
        else:
            raw["aggregate"] = {"op": "count"}
        if group_field is None and fields:
            raise Fault("SQL_REFUSED",
                        "a select list mixing fields and an "
                        "aggregate needs GROUP BY to say what "
                        "the fields group; without it the "
                        "statement is refused by name "
                        "(DESIGN v8)")
    # ---- presentation: select list, order, limit
    pres_items = "*"
    pres_select = "*"
    if not select_star:
        pres_items = []
        shown = []
        for it in items:
            if it[0] == "agg":
                # The select list of an aggregate or grouped
                # statement IS its aggregate (plus the group
                # field): there is no payload projection —
                # pres_items stays "*" for such statements,
                # set after this loop.
                shown.append("COUNT(*)" if it[1] == "count"
                             else "%s(%s)" % (
                                 it[1].upper(),
                                 "%s.%s" % (it[2], it[3])
                                 if it[2] else it[3]))
                continue
            _tag, qual, fname = it
            if join is None:
                side_of(qual, "a select field")
                s = "self"
            elif qual is None:
                s = "both"
            elif qual == from_coll:
                s = "left"
            elif qual == join["coll"]:
                s = "right"
            else:
                raise Fault("SQL_REFUSED",
                            "a select field names collection "
                            "%r; the statement reads %r and %r "
                            "(DESIGN v8)"
                            % (qual, from_coll, join["coll"]))
            pres_items.append({"side": s, "field": fname})
            shown.append("%s.%s" % (qual, fname) if qual
                         else fname)
        pres_select = shown
        if agg is not None:
            pres_items = "*"
    pres_order = None
    if order is not None:
        (oqual, oname), desc = order
        if agg is not None and group_field is None:
            raise Fault("SQL_REFUSED",
                        "ORDER BY over a single aggregate is "
                        "refused by name: the aggregate is "
                        "the whole answer and there is "
                        "nothing to sort (DESIGN v8)")
        if group_field is not None:
            if oname != group_field[1]:
                raise Fault("SQL_REFUSED",
                            "a grouped statement orders by "
                            "its group field (%r); found %r "
                            "(DESIGN v8)"
                            % (group_field[1], oname))
            pres_order = {"target": "group", "side": "self",
                          "field": oname, "desc": desc}
        elif join is not None:
            s = side_of(oqual, "the ORDER BY field")
            pres_order = {"target": "record",
                          "side": "left" if s in (None, "left")
                          else s,
                          "field": oname, "desc": desc}
        else:
            side_of(oqual, "the ORDER BY field")
            pres_order = {"target": "record", "side": "self",
                          "field": oname, "desc": desc}
        if pres_order["side"] is None:
            pres_order["side"] = "left"
    pres = {"select": pres_select, "items": pres_items,
            "order_by": pres_order, "limit": limit,
            "grouped": group_field is not None}
    return _normalize_query(raw), pres


def translate_sql(text):
    """The pure SQL translation (DESIGN v8): the canonical
    (normalized) ask a statement translates to, plus its
    presentation block. Exposed for inspection and proof —
    the same function ask_sql runs, so what is inspected is
    what executes."""
    return _sql_translate(text)


def _sql_project_value(value, fields):
    """Project one payload to the named fields. Only JSON
    object payloads project; anything else passes through
    whole (projection judges contents, and what it cannot
    judge it does not rewrite — the engine counts such
    payloads in its own honesty meta). A field the record
    does not hold is absent from its projection: projection
    never invents a null."""
    if not isinstance(value, bytes):
        return value
    try:
        obj = json.loads(value.decode("utf-8"))
    except Exception:
        return value
    if not isinstance(obj, dict):
        return value
    proj = {f: obj[f] for f in fields if f in obj}
    return json.dumps(proj, sort_keys=True,
                      separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _sql_project(rec, items):
    if isinstance(rec.get("left"), dict):
        out = dict(rec)
        lf = [it["field"] for it in items
              if it["side"] in ("left", "both")]
        rf = [it["field"] for it in items
              if it["side"] in ("right", "both")]
        left = dict(rec["left"])
        left["value"] = _sql_project_value(left.get("value"),
                                           lf)
        out["left"] = left
        if rec.get("right") is not None:
            right = dict(rec["right"])
            right["value"] = _sql_project_value(
                right.get("value"), rf)
            out["right"] = right
        return out
    out = dict(rec)
    out["value"] = _sql_project_value(
        rec.get("value"), [it["field"] for it in items])
    return out


def _sql_sort_records(rows, ob):
    """ORDER BY as presentation (DESIGN v8): values order as
    ask's scalar order (the group order); records missing the
    field — or holding null, an object or an array there —
    sort after all present values in both directions; ties
    keep chain order (the sort is stable, and Python's
    reverse keeps equal elements in their original order,
    so DESC reverses the value comparison only)."""
    def field_value(rec):
        r = rec
        if ob["side"] in ("left", "right"):
            r = rec.get(ob["side"])
            if r is None:
                return None, False
        v = r.get("value")
        if isinstance(v, bytes):
            try:
                v = json.loads(v.decode("utf-8"))
            except Exception:
                return None, False
        if not isinstance(v, dict) or ob["field"] not in v:
            return None, False
        val = v[ob["field"]]
        if val is None or isinstance(val, (dict, list)):
            return None, False
        return val, True

    present, missing = [], []
    for r in rows:
        val, ok = field_value(r)
        (present if ok else missing).append((val, r))
    present.sort(key=lambda t: _group_sort_key(t[0]),
                 reverse=ob["desc"])
    return [r for _v, r in present] + [r for _v, r in missing]


def _sql_present(res, pres):
    """Apply a statement's presentation (projection, ORDER
    BY, LIMIT) to an ask result. The canonical answer —
    matched, aggregate, groups, join block, meta — is the
    ask's own, untouched; only the returned rows are shaped,
    and the presentation block in the result names itself
    unsealed (DESIGN v8)."""
    out = dict(res)
    if pres["grouped"]:
        rows = list(res["groups"] or [])
        ob = pres["order_by"]
        if ob is not None:
            rows.sort(key=lambda g: _group_sort_key(g["key"]),
                      reverse=ob["desc"])
        if pres["limit"] is not None:
            rows = rows[:pres["limit"]]
        out["groups"] = rows
        applied, returned = "groups", len(rows)
    else:
        rows = list(res["records"])
        if pres["items"] != "*":
            rows = [_sql_project(r, pres["items"])
                    for r in rows]
        ob = pres["order_by"]
        if ob is not None:
            rows = _sql_sort_records(rows, ob)
        if pres["limit"] is not None:
            rows = rows[:pres["limit"]]
        out["records"] = rows
        applied, returned = "records", len(rows)
    ob = pres["order_by"]
    out["presentation"] = {
        "select": pres["select"],
        "order_by": ({"field": ob["field"], "side": ob["side"],
                      "direction": "DESC" if ob["desc"]
                      else "ASC"} if ob is not None else None),
        "limit": pres["limit"],
        "applied_to": applied,
        "returned": returned,
        "sealed": False}
    return out


def _world_from(entries):
    """The read model over a chain (or a prefix of one): key and
    stream maps with positions, expiry and compaction maps. The
    query layer builds its world from exactly the entries it is
    judging — the live chain for ask(), a sealed prefix for
    judging an attestation."""
    by_key, by_stream, expired, compacted = {}, {}, {}, {}
    for e in entries:
        k = e["kind"]
        if k == "put":
            by_key.setdefault(e["key"], []).append(e)
        elif k == "append":
            lst = by_stream.setdefault(e["stream"], [])
            e2 = dict(e)
            e2["position"] = len(lst)
            lst.append(e2)
        elif k == "expire":
            expired[e["target_seq"]] = e
        elif k == "compact":
            for r in e["removed"]:
                compacted[r["seq"]] = e
    return by_key, by_stream, expired, compacted


def _query_commitment(nq, refs, aggregate, groups=None, join=None,
                      sql=None):
    """The hash an attestation seals over what it saw: the
    normalized question, the matched (seq, payload_hash) pairs in
    chain order, and the aggregate. The payload bytes themselves
    never enter the chain — their hashes do, as everywhere here.
    v7: a grouped attestation also seals its groups, and a join
    attestation its pair references (4-wide refs) and its join
    block — the extra keys enter the body ONLY when present, so
    a pre-v7 attestation's commitment is byte-identical to the
    one its sealing computed. v8: a SQL-door attestation also
    seals the original SQL text under the same rule (the `sql`
    key enters only when present), so the attested text is
    bound by the commitment exactly as the question is."""
    body = {"query": nq, "refs": refs, "aggregate": aggregate}
    if groups is not None:
        body["groups"] = groups
    if join is not None:
        body["join"] = join
    if sql is not None:
        body["sql"] = sql
    return _sha256(json.dumps(body, sort_keys=True,
                              separators=(",", ":"),
                              ensure_ascii=False).encode("utf-8"))


def _scalar_bucket(v):
    """A hashable bucket key for a JSON scalar under ask's
    equality rules: numbers share a bucket numerically (1 and
    1.0 are one key), a bool is its own bucket (JSON true is
    not the number 1), text and null their own. Used by the
    v7 group_by buckets and the join pairing index."""
    if v is None:
        return ("null", 0)
    if isinstance(v, bool):
        return ("bool", v)
    if _is_num(v):
        return ("num", v)
    return ("text", v)


def _group_sort_key(kv):
    """The deterministic group order (DESIGN v7): null first,
    then bools, numbers, text — each ascending within its
    kind, so two runs of one question produce byte-identical
    group lists."""
    if kv is None:
        return (0, 0)
    if isinstance(kv, bool):
        return (1, kv)
    if _is_num(kv):
        return (2, kv)
    return (3, kv)


def _refs_of(res):
    """The reference list an attestation seals for a result:
    [seq, payload_hash] per record — or, for a join result
    (v7), [left_seq, left_hash, right_seq, right_hash] per
    pair, with nulls for an unmatched right side. ask(),
    build_view() and the attestation judge all take their
    refs from here, so what is sealed is exactly what is
    re-judged."""
    if res.get("join") is not None:
        out = []
        for p in res["records"]:
            left, right = p["left"], p["right"]
            out.append([left["seq"],
                        left["entry"]["payload_hash"],
                        right["seq"] if right is not None else None,
                        right["entry"]["payload_hash"]
                        if right is not None else None])
        return out
    return [[r["seq"], r["entry"]["payload_hash"]]
            for r in res["records"]]


class PendingEntry:
    """A write staged inside a batch. It is NOT a receipt: until the
    batch seals, `committed` is False and `seq`/`entry` are None —
    the write has not happened, and this object never pretends
    otherwise. After commit_batch(), `entry` is the sealed receipt."""

    def __init__(self, kind, name):
        self.kind = kind
        self.name = name
        self.seq = None
        self.entry = None
        self.committed = False

    def __repr__(self):
        return "<PendingEntry %s %r seq=%s>" % (
            self.kind, self.name,
            self.seq if self.committed else "unsealed")


def _seal_locked(fn):
    """Serialize a sealing method under the store's seal lock.
    v9: the anchoring timer thread is a second sealer inside the
    process; every method that constructs chain entries from
    live state (seq / prev / head) holds the same lock, so a
    timer anchor can never interleave with an entry under
    construction. The lock is re-entrant: sealing paths nest
    (a put's post-seal bookkeeping seals the anchor it made
    due, a checkpoint seals its anchor after itself)."""
    @functools.wraps(fn)
    def inner(self, *a, **kw):
        with self._seal_lock:
            return fn(self, *a, **kw)
    return inner


class Store:
    def __init__(self, path, writable=False, anchor_every=None,
                 auto_checkpoint=None, cache_bytes=None,
                 disk_cache_bytes=None, anchor_bytes=None,
                 anchor_seconds=None, vfc_every=None,
                 vfc_witness_url=None):
        self.path = path
        self.chain_path = os.path.join(path, CHAIN_FILE)
        self.payload_dir = os.path.join(path, PAYLOAD_DIR)
        self.checkpoint_dir = os.path.join(path, CHECKPOINT_DIR)
        self.segment_dir = os.path.join(path, SEGMENT_DIR)
        self.writable = writable
        self.anchor_every = DEFAULT_ANCHOR_EVERY if anchor_every is None \
            else anchor_every
        # v9 (P3 hybrid anchoring): the byte and time triggers
        # beside the entry trigger. None selects the adopted
        # defaults; 0 disables that trigger.
        self.anchor_bytes = DEFAULT_ANCHOR_BYTES \
            if anchor_bytes is None else anchor_bytes
        self.anchor_seconds = DEFAULT_ANCHOR_SECONDS \
            if anchor_seconds is None else anchor_seconds
        # v9 (the guard): the seal lock serializes every sealing
        # path against the anchoring timer. The counters are
        # computed in _load; the timer arms there too, once the
        # open-time guard has passed.
        self._seal_lock = threading.RLock()
        # v10 (the incremental guard): the verified-frontier
        # checkpoint's cadence and carried state. None selects
        # the default cadence; 0 disables the VFC path (the
        # open-time guard is then the v9 full verify, exactly
        # as before). vfc_status records how the open was
        # judged — {"mode": "checkpoint"|"full", ...} — for
        # operators and proof harnesses to read.
        self.vfc_every = DEFAULT_VFC_EVERY if vfc_every is None \
            else vfc_every
        self.vfc_status = None
        # v12 (witness placement): the remote VFC-tip witness.
        # Resolution order: the explicit argument, then the
        # STRATA_WITNESS_URL environment variable (the variable
        # the shadows' dual-witness wrapper exports), then
        # None — unconfigured, the store witnesses locally
        # only, exactly as v11. _vfc_remote_state carries the
        # last known remote-witness state (this session's, or
        # the sibling state file's) for vfc_status to surface.
        self.vfc_witness_url = (
            vfc_witness_url
            or os.environ.get("STRATA_WITNESS_URL")
            or None)
        if self.vfc_witness_url:
            self.vfc_witness_url = \
                self.vfc_witness_url.rstrip("/")
        self._vfc_remote_state = None
        self.audit_hold = {"held": False}   # v11 (R2): the
                                    # audit record's hold
                                    # state, filled by _load
        self._vfc_minted = None     # latest VFC body this chain
                                    # carries (validated or minted
                                    # by this session), or None
        self._vfc_since = 0         # seals since the last mint
        self._since_anchor_bytes = 0
        self._last_anchor_ts = None
        self._anchor_timer = None
        self._anchor_timer_stop = None
        self._timer_error = None
        self.auto_checkpoint = auto_checkpoint
        self._cache_limit = DEFAULT_CACHE_BYTES if cache_bytes is None \
            else cache_bytes
        self._cache = OrderedDict()       # seq -> payload bytes
        self._cache_used = 0
        self._cache_hits = 0
        self._cache_misses = 0
        self._lock_fd = None
        self._batch = None                # {"ops": [...], "max": int}
        self.close_error = None
        self.opened_from_checkpoint = None
        self.recovered = {"torn_tail_bytes": 0, "orphan_payloads": [],
                          "temp_files": [], "scrubs_completed": [],
                          "orphan_checkpoints": [],
                          "temp_checkpoints": [],
                          "keys_shredded": [], "orphan_keys": [],
                          "compact_scrubs_completed": [],
                          "segment_torn_bytes": 0,
                          "segment_records_dropped": [],
                          "segment_scrubs_completed": [],
                          "orphan_segments": []}
        ident = load_identity(path)
        self._secret = ident[0] if ident else None
        self._public = ident[1] if ident else None
        self.signer = identity_string(self._public) \
            if self._public else None
        # v3: encryption marker + master key (held in the
        # environment, never in the store). A store may be opened
        # and verified without the key; payloads simply stay shut,
        # and any read that needs one faults by name.
        self.keys_dir = os.path.join(path, KEYS_DIR)
        self._encrypted = False
        self._master_key = None
        self._key_env = DEFAULT_KEY_ENV
        marker_path = os.path.join(path, ENCRYPTION_FILE)
        if os.path.exists(marker_path):
            with open(marker_path) as f:
                marker = json.load(f)
            self._encrypted = True
            self._key_env = marker.get("key_env", DEFAULT_KEY_ENV)
            raw = os.environ.get(self._key_env)
            if raw:
                try:
                    self._master_key = bytes.fromhex(raw)
                except ValueError:
                    raise Fault(
                        "ENCRYPTION_KEY_INVALID",
                        "%s does not hold hex key material"
                        % self._key_env)
                if len(self._master_key) != 32:
                    raise Fault(
                        "ENCRYPTION_KEY_INVALID",
                        "%s must hold exactly 32 bytes (64 hex "
                        "chars), got %d" % (self._key_env,
                                            len(self._master_key)))
            # v5 (key rotation): during a rotation's dual-key
            # window, record keys are wrapped under TWO masters.
            # The previous master may be supplied alongside, in
            # <KEY_ENV>_PREV; unwrapping tries the current key
            # first, then the previous. Outside a window the
            # variable is simply absent.
            self._prev_master_key = None
            raw_prev = os.environ.get(self._key_env + "_PREV")
            if raw_prev:
                try:
                    cand = bytes.fromhex(raw_prev)
                    if len(cand) == 32:
                        self._prev_master_key = cand
                except ValueError:
                    self._prev_master_key = None
        self._master_keys = [k for k in
                             (self._master_key,
                              getattr(self, "_prev_master_key", None))
                             if k is not None]
        # v5: creation bookkeeping (store.json) — how this store
        # was signed, and whether packing is its layout. Absence
        # is the pre-v5 state and is reported as such, never
        # silently upgraded.
        self.signing_mode = "legacy"
        store_meta = {}
        meta_path = os.path.join(path, STORE_FILE)
        if os.path.exists(meta_path):
            try:
                with open(meta_path) as f:
                    store_meta = json.load(f)
            except Exception:
                store_meta = {}
            self.signing_mode = store_meta.get(
                "signing", "legacy")
        self._store_meta = store_meta
        self._packed = bool(store_meta.get("pack")) \
            or os.path.isdir(self.segment_dir)
        # v5: segment state (filled by _load_segments) and the
        # persistent disk cache (filled by _disk_cache_open).
        self._seg_map = {}            # seq -> (file name, offset, len)
        self._seg_manifests = {}      # seq -> manifest entry
        self._pending_records = []    # [(seq, offset, len)] in order
        self._pending_size = 0
        self._pending_torn = 0
        self._dc_limit = DEFAULT_DISK_CACHE_BYTES \
            if disk_cache_bytes is None else disk_cache_bytes
        self._dc_index = OrderedDict()  # payload_hash -> (offset, len)
        self._dc_used = 0
        self._dc_hits = 0
        self._dc_misses = 0
        self._dc_drops = 0
        self._dc_dead = set()         # hashes dropped this session
        self._load(writable)

    # -- lifecycle ------------------------------------------------------

    @classmethod
    def create(cls, path, sign=None, encrypt=False, pack=False,
               **kw):
        """Create a store. v5: SIGNING IS THE DEFAULT — sign=None
        means signed; sign=False is the named opt-out, recorded
        in store.json at creation (signing_mode
        "unsigned-opt-out"), so a later reader can tell an
        unsigned-by-decision store from a pre-v5 one. pack=True
        selects the segment-packed payload layout."""
        if os.path.exists(os.path.join(path, CHAIN_FILE)):
            raise Fault("STORE_EXISTS", "%s already holds a store" % path)
        if sign is None:
            sign = True
        os.makedirs(os.path.join(path, PAYLOAD_DIR), exist_ok=True)
        if encrypt:
            # Encryption without authorship would hide data behind
            # an anonymous key; the encrypted store is a signed
            # store too, so who sealed it is as provable as what.
            sign = True
            os.makedirs(os.path.join(path, KEYS_DIR), exist_ok=True)
        if sign and load_identity(path) is None:
            create_identity(path)
        if pack:
            os.makedirs(os.path.join(path, SEGMENT_DIR),
                        exist_ok=True)
        meta = {"version": 1,
                "signing": "signed" if sign
                           else "unsigned-opt-out",
                "pack": bool(pack)}
        fd = os.open(os.path.join(path, STORE_FILE),
                     os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        try:
            os.write(fd, json.dumps(meta).encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        if encrypt:
            marker = {"version": 1, "alg": "HS256-STREAM",
                      "key_env": DEFAULT_KEY_ENV}
            fd = os.open(os.path.join(path, ENCRYPTION_FILE),
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            try:
                os.write(fd, json.dumps(marker).encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)
        with open(os.path.join(path, CHAIN_FILE), "wb") as f:
            f.flush()
            os.fsync(f.fileno())
        _fsync_dir(path)
        return cls(path, writable=True, **kw)

    @classmethod
    def open(cls, path, writable=False, **kw):
        if not os.path.exists(os.path.join(path, CHAIN_FILE)):
            raise Fault("NO_STORE", "no STRATA store at %s" % path)
        return cls(path, writable=writable, **kw)

    def _load(self, writable):
        if writable:
            if self.signer is not None and self._secret is None:
                raise Fault(
                    "IDENTITY_SECRET_MISSING",
                    "store at %s is signed (%s) but its key file holds "
                    "no secret; a writer must hold the key"
                    % (self.path, self.signer))
            lock_path = os.path.join(self.path, LOCK_FILE)
            self._lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT,
                                    0o644)
            try:
                fcntl.flock(self._lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                os.close(self._lock_fd)
                self._lock_fd = None
                raise Fault("STORE_LOCKED",
                            "another writer holds %s" % self.path)
        scan = _scan_chain_fast(self.chain_path, self.path)
        if scan is None:
            scan = _scan_chain(self.chain_path)
        self.opened_from_checkpoint = scan.from_checkpoint
        if scan.mid_fault is not None and writable:
            # A writer never builds on a chain broken in the middle.
            # A reader may still open: verify() re-scans the disk and
            # names the fault; reads see only the valid prefix.
            if self._lock_fd is not None:
                fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
                os.close(self._lock_fd)
                self._lock_fd = None
            f = scan.mid_fault
            raise IntegrityFault(f["code"],
                                 "chain broken at entry %d: %s"
                                 % (f["seq"], f["message"]))
        self._entries = scan.entries
        self._load_segments()
        self._reindex()
        if writable:
            self._reconcile(scan)
        self._disk_cache_open()
        self._since_anchor = 0
        self._since_anchor_bytes = 0
        self._last_anchor_ts = None
        self._since_checkpoint = 0
        for e in reversed(self._entries):
            if e["kind"] == "anchor":
                self._last_anchor_ts = e["ts"]
                break
            self._since_anchor += 1
            self._since_anchor_bytes += e.get("payload_len", 0) or 0
        if self._last_anchor_ts is None:
            self._last_anchor_ts = self._entries[-1]["ts"] \
                if self._entries else time.time()
        for e in reversed(self._entries):
            if e["kind"] == "checkpoint":
                break
            self._since_checkpoint += 1
        # v11 (R2): the audit record's hold state rides on
        # every handle, readers included — a reader can see the
        # store is held, and why, from the handle itself.
        self.audit_hold = audit_hold_status(self.path)
        if writable:
            # v9 (the guard): a writer never builds on a tail it
            # has not judged. The disk is verified exactly as it
            # lies, on a fresh read-only pass, and an unverified
            # tail refuses the open for write — before any write
            # can happen, before the timer arms.
            self._audit_hold_check()
            self._guard_open_check()
            self._anchor_timer_start()

    # -- v9: the verify-before-write guard ---------------------
    # -- v10: the frontier it carries, and how the open is judged

    def _guard_open_check(self):
        """Judge the disk and refuse this writable open if the
        tail is unverified: any verification error, or — in a
        signed store — any entry beyond signed coverage. (An
        unsigned store has no coverage to be beyond; its refusal
        condition is errors alone.) The refusal releases the
        write lock it would otherwise strand, and names the one
        repair.

        v10: a signed, unencrypted store with the VFC path
        enabled first tries the incremental judgment — validate
        the verified-frontier checkpoint, check it against the
        witnessed tip, verify only the segment past the
        frontier. Any failure of that path (no VFC yet, a void
        VFC, a segment that does not verify) falls back to the
        v9 full verify below, which remains the final judge of
        every refusal; the frontier is then re-established from
        it. The one refusal the full verify cannot produce —
        witnessed rollback — is raised by the VFC layer itself,
        by name, because the witness is its only evidence."""
        if self._vfc_active():
            outcome = self._vfc_open()
            if outcome == "checkpoint":
                return
        st = tail_status(self.path)
        refuse = bool(st["errors"]) or (
            self.signer is not None
            and bool(st["unverified_tail_seqs"]))
        if refuse:
            if self._lock_fd is not None:
                fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
                os.close(self._lock_fd)
                self._lock_fd = None
            raise UnverifiedTailRefusal(st)
        if self._vfc_active():
            self._vfc_establish(st)
            # v12: a fallback open that re-established the
            # frontier also offered the new tip remotely (the
            # mint records the outcome); surface that outcome
            # beside the open's own judgment, so an unwitnessed
            # frontier is named at the open that created it.
            if isinstance(self.vfc_status, dict) \
                    and self._vfc_remote_state is not None:
                rs = self._vfc_remote_state
                self.vfc_status["remote_witness"] = {
                    "status": rs.get("last_result"),
                    "witnessed_counter":
                        rs.get("witnessed_counter"),
                    "detail": rs.get("last_detail")}

    def _audit_hold_check(self):
        """v11 (R2): if an audit of record has fired on this
        store and the owner has not lifted the hold, refuse
        this writable open by name — before the guard, before
        any mutation — and release the write lock it would
        otherwise strand. The hold state is derived fresh from
        the audit record, so a lift recorded by the owner's
        act is honored by the next open with no restart."""
        st = audit_hold_status(self.path)
        self.audit_hold = st
        if st["held"]:
            if self._lock_fd is not None:
                fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
                os.close(self._lock_fd)
                self._lock_fd = None
            raise AuditHoldRefusal(st)

    def _vfc_active(self):
        """The VFC path's scope, stated in one place: signed
        stores (a signer must attest), unencrypted stores (an
        encrypted entry's payload hash is not a hash of the
        bytes on disk, so the segment judgment cannot recompute
        it), writable opens only, cadence not disabled."""
        return bool(self.vfc_every) and self.signer is not None \
            and not self._encrypted and self.writable

    def _vfc_store_id(self, create=False):
        """The store's identity fingerprint: a random binding
        minted once into store.json and carried by every VFC.
        Copies of a store share it (they are the same store);
        the signer is bound separately in every VFC, so a store
        re-keyed under a new signer voids its old frontier."""
        sid = self._store_meta.get("store_id")
        if sid:
            return sid
        if not create:
            return None
        sid = hashlib.sha256(
            VFC_STORE_ID_DOMAIN + os.urandom(32)).hexdigest()
        self._store_meta["store_id"] = sid
        self._write_store_meta()
        return sid

    def _vfc_witness_path(self):
        ap = os.path.abspath(self.path)
        return os.path.join(
            os.path.dirname(ap),
            os.path.basename(ap) + ".vfcwitness.json")

    def _vfc_read_witness(self):
        """The witnessed tip, or None when no usable witness
        record exists. A witness whose signature does not
        verify, or that names another store or signer, is not
        evidence and is ignored — deleting the witness is
        equally available to whoever could forge it, so a bad
        witness adds a note, not a refusal."""
        p = self._vfc_witness_path()
        if not os.path.exists(p):
            return None
        try:
            with open(p) as f:
                tip = json.load(f)
            if tip.get("signer") != self.signer \
                    or tip.get("store_id") \
                    != self._store_meta.get("store_id"):
                return None
            sig = bytes.fromhex(tip.get("sig", ""))
            if not ed_checkvalid(sig, _vfc_tip_message(tip),
                                 self._public):
                return None
            return tip
        except Exception:
            return None

    def _vfc_write_witness(self, body):
        """Witness the latest minted tip beside the store (a
        sibling file, never inside it: a rollback of the store
        directory alone leaves the witness standing). This is
        the local form of the dual-witness pattern; a rollback
        that also replaces the witness file is the residual
        the design names."""
        tip = {"store_id": body["store_id"],
               "vfc_counter": body["vfc_counter"],
               "vfc_hash": body["vfc_hash"],
               "signer": self.signer}
        tip["sig"] = ed_sign(_vfc_tip_message(tip),
                             self._secret, self._public).hex()
        p = self._vfc_witness_path()
        tmp = p + ".tmp-%d" % os.getpid()
        with open(tmp, "w") as f:
            json.dump(tip, f)
            f.flush()
            os.fsync(f.fileno())
        os.rename(tmp, p)
        _fsync_dir(os.path.dirname(p))

    # -- v12: the remote tip witness ------------------------------
    # The same signed tip, carried to a witness service on an
    # independent machine (bindings/witness.py's tip book). The
    # client side mirrors the head-statement discipline exactly:
    # the store judges what the witness holds under its own key
    # and never takes the witness's word for it; a witness that
    # cannot be asked, or whose record does not validate, is a
    # named state in vfc_status — never a silent pass and never
    # a refusal the local evidence did not earn.

    def _vfc_tip_of(self, body):
        """The signed tip object for a VFC body — the exact
        record the local witness file carries."""
        tip = {"store_id": body["store_id"],
               "vfc_counter": body["vfc_counter"],
               "vfc_hash": body["vfc_hash"],
               "signer": self.signer}
        tip["sig"] = ed_sign(_vfc_tip_message(tip),
                             self._secret, self._public).hex()
        return tip

    def _vfc_remote_state_path(self):
        ap = os.path.abspath(self.path)
        return os.path.join(
            os.path.dirname(ap),
            os.path.basename(ap) + VFC_REMOTE_SUFFIX)

    def _vfc_read_remote_state(self):
        """The sibling remote-witness state file's contents,
        or {} when none exists or it does not parse. The file
        is a record of attempts and outcomes, never evidence:
        judgments read the witness itself, live, when it can
        be asked."""
        try:
            with open(self._vfc_remote_state_path()) as f:
                st = json.load(f)
            return st if isinstance(st, dict) else {}
        except Exception:
            return {}

    def _vfc_record_remote_state(self, **kw):
        """Merge fields into the sibling remote-witness state
        file and this session's carried state. Best-effort by
        design: recording a witness outcome must never fail
        the act that produced it."""
        st = self._vfc_read_remote_state()
        st.update(kw)
        st["store_id"] = self._store_meta.get("store_id")
        st["signer"] = self.signer
        st["url"] = self.vfc_witness_url
        self._vfc_remote_state = dict(st)
        try:
            p = self._vfc_remote_state_path()
            tmp = p + ".tmp-%d" % os.getpid()
            with open(tmp, "w") as f:
                json.dump(st, f)
                f.flush()
                os.fsync(f.fileno())
            os.rename(tmp, p)
            _fsync_dir(os.path.dirname(p))
        except Exception:
            pass
        return self._vfc_remote_state

    def _vfc_push_remote_witness(self, body):
        """Offer a minted tip to the remote witness. NEVER
        raises: a mint whose witness is down still seals, and
        the outcome — witnessed, refused by name, or
        unreachable — is recorded in the sibling state file
        and returned. The remote book is monotonic, so a
        catch-up offer of an older tip is refused by name
        (vfc_tip_regression) and recorded as such; that
        refusal is information, not damage."""
        if not self.vfc_witness_url:
            return {"status": "not_configured"}
        tip = self._vfc_tip_of(body)
        url = self.vfc_witness_url + "/vfc-tip"
        payload = json.dumps(
            {"tip": tip,
             "pubkey": self._public.hex()}).encode("utf-8")
        req = urllib.request.Request(
            url, data=payload, method="POST",
            headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(
                    req, timeout=VFC_WITNESS_TIMEOUT) as r:
                ans = json.loads(r.read().decode("utf-8"))
            return self._vfc_record_remote_state(
                witnessed_counter=tip["vfc_counter"],
                witnessed_hash=tip["vfc_hash"],
                last_attempt_at=time.time(),
                last_result="witnessed",
                last_detail=("already_held"
                             if ans.get("already_held")
                             else "anchored"))
        except urllib.error.HTTPError as e:
            code = None
            try:
                code = json.loads(
                    e.read().decode("utf-8")).get("error")
            except Exception:
                pass
            return self._vfc_record_remote_state(
                last_attempt_at=time.time(),
                last_result="refused:%s" % (code or e.code),
                last_detail="the remote witness refused the "
                            "tip (HTTP %d)" % e.code)
        except Exception as e:
            return self._vfc_record_remote_state(
                last_attempt_at=time.time(),
                last_result="unreachable",
                last_detail="the remote witness at %s did "
                            "not answer: %s"
                            % (self.vfc_witness_url, e))

    def _vfc_read_remote_witness(self):
        """Read the remote witness's held tip for this store
        and judge it under the store's own key, exactly as the
        local witness is judged. Returns (tip, state): tip is
        the validated held tip or None; state names what the
        asking found — witnessed / no_record / unreachable /
        invalid — for vfc_status. An invalid record is ignored
        as evidence, on the local witness's rule: whoever could
        corrupt it could as easily delete it, so it adds a
        note, not a refusal."""
        url = self.vfc_witness_url + "/vfc-tip/" \
            + (self._store_meta.get("store_id") or "")
        try:
            with urllib.request.urlopen(
                    url, timeout=VFC_WITNESS_TIMEOUT) as r:
                held = json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None, {"status": "no_record",
                              "detail": "the remote witness "
                                        "holds no tip for "
                                        "this store"}
            return None, {"status": "unreachable",
                          "detail": "the remote witness "
                                    "answered HTTP %d" % e.code}
        except Exception as e:
            return None, {"status": "unreachable",
                          "detail": "the remote witness at %s "
                                    "did not answer: %s"
                                    % (self.vfc_witness_url, e)}
        tip = held.get("tip") if isinstance(held, dict) \
            else None
        try:
            if not isinstance(tip, dict) \
                    or tip.get("signer") != self.signer \
                    or tip.get("store_id") \
                    != self._store_meta.get("store_id"):
                raise ValueError("identity")
            sig = bytes.fromhex(tip.get("sig", ""))
            if not ed_checkvalid(sig, _vfc_tip_message(tip),
                                 self._public):
                raise ValueError("signature")
        except Exception:
            return None, {"status": "invalid",
                          "detail": "the record the remote "
                                    "witness holds does not "
                                    "validate as this store's "
                                    "tip; ignored as evidence"}
        return tip, {"status": "witnessed",
                     "vfc_counter": tip["vfc_counter"],
                     "vfc_hash": tip["vfc_hash"]}

    def _vfc_remote_open_check(self, body):
        """The remote leg of the open judgment, run beside the
        local witness check. A validated remote tip the
        presented store does not descend from refuses the open
        by name, with the remote witness named as the evidence
        (VFCRollbackRefusal, source="remote"). Any lesser
        outcome is returned as the named state vfc_status
        carries. When the remote book merely LAGS the
        presented tip (the history it holds is present in this
        chain; only its witnessing of the newer tip is
        missing), the open itself offers the validated tip —
        the same act witness_vfc() performs by hand — so the
        witnessed frontier catches up at the next open rather
        than waiting for the next mint. A witness holding
        nothing for this store is enrolled the same way, at
        first open."""
        if not self.vfc_witness_url:
            return {"status": "not_configured"}
        tip, state = self._vfc_read_remote_witness()
        if tip is None:
            if state["status"] == "unreachable":
                last = self._vfc_read_remote_state()
                if last.get("witnessed_counter") is not None:
                    state["last_witnessed_counter"] = \
                        last["witnessed_counter"]
                    state["last_witnessed_hash"] = \
                        last.get("witnessed_hash")
            elif state["status"] == "no_record":
                # First contact: the witness holds nothing for
                # this store. Offer the presented, validated
                # tip now — enrollment at first open, not at
                # some later mint — and say which happened.
                out = self._vfc_push_remote_witness(body)
                res = out.get("last_result") \
                    if isinstance(out, dict) else None
                state["catch_up"] = res
                if res == "witnessed":
                    state["status"] = "witnessed"
                    state["enrolled"] = True
                    state["vfc_counter"] = body["vfc_counter"]
                    state["vfc_hash"] = body["vfc_hash"]
            self._vfc_remote_state = state
            return state
        self._vfc_check_witness(body, tip, source="remote")
        state["presented_counter"] = body["vfc_counter"]
        if tip["vfc_counter"] < body["vfc_counter"]:
            state["lagging_by"] = body["vfc_counter"] \
                - tip["vfc_counter"]
            out = self._vfc_push_remote_witness(body)
            state["catch_up"] = out.get("last_result") \
                if isinstance(out, dict) else None
            if state["catch_up"] == "witnessed":
                state["vfc_counter"] = body["vfc_counter"]
                state["vfc_hash"] = body["vfc_hash"]
                state["lagging_by"] = 0
        self._vfc_remote_state = state
        return state

    def _vfc_chain_records(self):
        """The chain's own vfc entries, in order: [(counter,
        body)] as sealed. The durable copy of the attestation
        sequence; the external file is only its fast path."""
        out = []
        for e in self._entries:
            if e["kind"] == "vfc" and isinstance(
                    e.get("vfc"), dict):
                out.append((e["vfc"].get("vfc_counter"),
                            e["vfc"]))
        return out

    def _vfc_open(self):
        """The incremental open judgment. Returns "checkpoint"
        when the frontier carried the judgment, "full" when the
        caller must fall back to the full verify (no VFC, a void
        VFC, or a segment that did not verify — the full verify
        then judges the refusal on the whole chain, exactly as
        v9 did). Raises VFCRollbackRefusal — the one judgment
        the fallback cannot make — when a witnessed tip
        contradicts the presented store. v12: with a remote
        witness configured, its book is consulted at the same
        point and under the same rule (source="remote"), and
        every terminal vfc_status carries the remote_witness
        state by name — witnessed, lagging, no_record,
        unreachable, invalid, or not_configured."""
        self.vfc_status = {"mode": "full", "reason": "no_vfc"}
        p = os.path.join(self.path, VFC_FILE)
        if not os.path.exists(p):
            return "full"
        try:
            with open(p) as f:
                body = json.load(f)
        except Exception:
            self.vfc_status = {"mode": "full",
                               "reason": "vfc_unreadable"}
            return "full"
        void = self._vfc_validate(body)
        if void is not None:
            self.vfc_status = {"mode": "full",
                               "reason": "vfc_void:" + void}
            return "full"
        wit = self._vfc_read_witness()
        self._vfc_open_wit = wit
        if wit is not None:
            self._vfc_check_witness(body, wit)
            self.vfc_status["witnessed"] = True
        remote = self._vfc_remote_open_check(body)
        ok, why = self._vfc_catch_up(body)
        if not ok:
            self.vfc_status = {"mode": "full",
                               "reason": "vfc_catch_up:" + why,
                               "remote_witness": remote}
            decl = _vbd_vfc_declaration(
                self.path, body, wit, remote,
                self._entries[-1]["seq"] if self._entries else 0,
                ("OPEN_FULL", None), "fail")
            if decl is not None:
                self.vfc_status["declaration"] = decl
            return "full"
        self._vfc_minted = body
        self._vfc_since = 0
        self.vfc_status = {
            "mode": "checkpoint",
            "frontier_seq": body["frontier_seq"],
            "vfc_counter": body["vfc_counter"],
            "caught_up_to": self._entries[-1]["seq"]
            if self._entries else 0,
            "witnessed": wit is not None,
            "remote_witness": remote}
        decl = _vbd_vfc_declaration(
            self.path, body, wit, remote,
            self.vfc_status["caught_up_to"],
            ("OPEN_CHECKPOINT", None), "pass")
        if decl is not None:
            self.vfc_status["declaration"] = decl
        return "checkpoint"

    def _vfc_validate(self, body):
        """Validate a presented VFC against the chain as loaded.
        Returns None when the frontier may be carried, else the
        name of the failure. A void VFC is never repaired by
        editing; the caller falls back and re-establishes."""
        try:
            core = _vfc_core(body)
            for k in ("store_id", "frontier_seq",
                      "frontier_entry_hash", "signed_through_seq",
                      "coverage_anchor_hash", "entry_count",
                      "spill_digest", "prev_vfc_hash",
                      "vfc_counter", "entry_seq", "signer"):
                if k not in core:
                    return "field_missing:" + k
            if body["signer"] != self.signer:
                return "signer_mismatch"
            sid = self._store_meta.get("store_id")
            if sid is None or body["store_id"] != sid:
                return "store_id_mismatch"
            if _vfc_hash(body) != body.get("vfc_hash"):
                return "hash_mismatch"
            sig = bytes.fromhex(body.get("sig", ""))
            if not ed_checkvalid(sig, _vfc_message(body),
                                 self._public):
                return "signature_invalid"
            head_seq = self._entries[-1]["seq"] \
                if self._entries else 0
            frontier = body["frontier_seq"]
            if frontier > head_seq:
                return "frontier_beyond_head"
            if body["entry_count"] != frontier:
                return "entry_count_mismatch"
            # Spot-check 1 (mandatory, O(1)): the entry at the
            # frontier still hashes to the attested hash.
            if frontier > 0:
                fe = self._entries[frontier - 1]
                if fe["seq"] != frontier \
                        or _entry_hash_as_sealed(fe) \
                        != body["frontier_entry_hash"]:
                    return "frontier_entry_mismatch"
            elif body["frontier_entry_hash"] != GENESIS:
                return "frontier_entry_mismatch"
            # Spot-check 2 (mandatory, O(1)): the anchor the
            # coverage claim names exists, is the store
            # signer's, and its signature and claim reproduce.
            st = body["signed_through_seq"]
            if st > 0:
                anchor = None
                for e in self._entries:
                    if e["hash"] == body["coverage_anchor_hash"]:
                        anchor = e
                        break
                if anchor is None or anchor["kind"] != "anchor" \
                        or anchor.get("covers_seq") != st \
                        or anchor.get("signer") != self.signer:
                    return "coverage_anchor_mismatch"
                asig = bytes.fromhex(anchor.get("sig", ""))
                if not ed_checkvalid(
                        asig,
                        _anchor_message(anchor["signer"],
                                        anchor["covers_seq"],
                                        anchor["head"]),
                        self._public):
                    return "coverage_anchor_signature_invalid"
            elif body["coverage_anchor_hash"] != GENESIS:
                return "coverage_anchor_mismatch"
            # The hash-chain of attestations: the previous VFC
            # in the chain must be the one this record names.
            records = self._vfc_chain_records()
            if body["vfc_counter"] > 1:
                prev = [b for (c, b) in records
                        if c == body["vfc_counter"] - 1]
                if not prev or _vfc_hash(prev[-1]) \
                        != body["prev_vfc_hash"]:
                    return "prev_vfc_mismatch"
            elif body["prev_vfc_hash"] != GENESIS:
                return "prev_vfc_mismatch"
            # The durable copy: the chain entry this record was
            # sealed as must carry the same attestation.
            if head_seq >= body["entry_seq"]:
                ce = self._entries[body["entry_seq"] - 1]
                if ce["seq"] != body["entry_seq"] \
                        or ce["kind"] != "vfc" \
                        or not isinstance(ce.get("vfc"), dict) \
                        or ce["vfc"].get("vfc_hash") \
                        != body["vfc_hash"]:
                    return "chain_disagreement"
            else:
                # The record was written but its entry never
                # sealed (a crash inside the mint): the chain
                # does not carry this attestation.
                return "entry_missing"
            # The spill the record binds must still digest to
            # the attested value over the frontier's records.
            digest = _spill_digest(
                os.path.join(self.path, VFC_SPILL_FILE), frontier)
            if digest is None:
                return "spill_missing"
            if digest != body["spill_digest"]:
                return "spill_digest_mismatch"
            return None
        except Exception as e:
            return "malformed:%s" % type(e).__name__

    def _vfc_check_witness(self, body, wit, source="local"):
        """Refuse — by name, before any mutation — when the
        presented tip does not descend from the witnessed tip.
        Descent: the presented counter is at least the
        witnessed counter, and the attestation the witness
        holds is in the presented chain, unchanged. v12: the
        same rule judges the remote witness's tip; source
        names which witness's evidence fired."""
        descended = body["vfc_counter"] >= wit["vfc_counter"]
        if descended and body["vfc_counter"] == wit["vfc_counter"]:
            descended = body["vfc_hash"] == wit["vfc_hash"]
        if descended and body["vfc_counter"] > wit["vfc_counter"]:
            match = [b for (c, b) in self._vfc_chain_records()
                     if c == wit["vfc_counter"]]
            descended = bool(match) and _vfc_hash(match[-1]) \
                == wit["vfc_hash"]
        if descended:
            return
        # VBD: the refusal carries its declaration — on this
        # instance's vfc_status (the open's terminal state, as far
        # as the discarded instance records it) and on the refusal
        # itself, the only carrier a refused open's caller holds.
        if source == "remote":
            decl_local = getattr(self, "_vfc_open_wit", None)
            decl_remote = {"status": "witnessed",
                           "vfc_counter": wit["vfc_counter"]}
        else:
            decl_local = wit
            decl_remote = {}
        decl = _vbd_vfc_declaration(
            self.path, body, decl_local, decl_remote,
            self._entries[-1]["seq"] if self._entries else 0,
            ("REFUSED", "VFC_ROLLBACK_DETECTED"), "not_reached")
        if decl is not None:
            self.vfc_status = {
                "mode": "checkpoint",
                "frontier_seq": body["frontier_seq"],
                "vfc_counter": body["vfc_counter"],
                "caught_up_to": self._entries[-1]["seq"]
                if self._entries else 0,
                "witnessed": decl_local is not None,
                "declaration": decl}
        if self._lock_fd is not None:
            fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
            os.close(self._lock_fd)
            self._lock_fd = None
        refusal = VFCRollbackRefusal(
            {"vfc_counter": body["vfc_counter"],
             "vfc_hash": body["vfc_hash"]},
            {"vfc_counter": wit["vfc_counter"],
             "vfc_hash": wit["vfc_hash"]},
            source=source)
        if decl is not None:
            refusal.declaration = decl
        raise refusal

    def _vfc_catch_up(self, body):
        """Verify the segment past the frontier, entry by
        entry: linkage, entry hashes, payload hashes from the
        bytes on disk, anchor signatures and coverage claims,
        expiry/compact cross-references, checkpoint snapshots,
        and the chain's own vfc records. Returns (True, "") on
        success — the caller then judges coverage over the
        whole chain, as the full verify would — or (False,
        reason) when the segment does not verify, in which
        case the caller falls back to the full verify and lets
        it judge. The spill is truncated to the attested
        frontier first, then re-extended over exactly the
        entries this pass verifies: a rewritten spill is a
        frontier mismatch at the next open, never an oracle."""
        frontier = body["frontier_seq"]
        running = body["frontier_entry_hash"]
        signed_through = body["signed_through_seq"]
        spill_path = os.path.join(self.path, VFC_SPILL_FILE)
        with open(spill_path, "r+b") as f:
            f.truncate(frontier * VFC_SPILL_RECORD)
        by_seq = {e["seq"]: e for e in self._entries}
        expired = {}
        for e in self._entries:
            if e["kind"] == "expire" and e["seq"] <= frontier:
                expired.setdefault(e["target_seq"], e)
        head_seq = self._entries[-1]["seq"] if self._entries else 0
        spill = open(spill_path, "ab")
        try:
            for seq in range(frontier + 1, head_seq + 1):
                e = by_seq.get(seq)
                if e is None:
                    return False, "seq_gap:%d" % seq
                if e["prev"] != running:
                    return False, "linkage:%d" % seq
                if _entry_hash_as_sealed(e) != e["hash"]:
                    return False, "entry_hash:%d" % seq
                kind = e["kind"]
                if kind in ("put", "append"):
                    blob = self._disk_payload_bytes(seq)
                    if blob is None:
                        return False, "payload_missing:%d" % seq
                    if _sha256(blob) != e["payload_hash"]:
                        return False, "payload_hash:%d" % seq
                elif kind == "anchor":
                    if e.get("signer") != self.signer \
                            or e.get("covers_seq") != seq - 1 \
                            or e.get("head") != running:
                        return False, "anchor_claim:%d" % seq
                    asig = bytes.fromhex(e.get("sig", ""))
                    if not ed_checkvalid(
                            asig,
                            _anchor_message(e["signer"],
                                            e["covers_seq"],
                                            e["head"]),
                            self._public):
                        return False, "anchor_signature:%d" % seq
                    signed_through = e["covers_seq"]
                elif kind == "expire":
                    tgt = by_seq.get(e["target_seq"])
                    if tgt is None \
                            or tgt["kind"] not in ("put", "append") \
                            or tgt["payload_hash"] \
                            != e["target_hash"] \
                            or e["target_seq"] in expired:
                        return False, "expiry_target:%d" % seq
                    expired[e["target_seq"]] = e
                elif kind == "compact":
                    for r in e.get("removed", []):
                        if r["seq"] not in by_seq:
                            return False, "compact_target:%d" % seq
                elif kind == "checkpoint":
                    snap = _snapshot_bytes(
                        self._entries, e["covers_seq"])
                    if _sha256(snap) != e["snapshot_hash"] \
                            or e["covers_head"] != by_seq[
                                e["covers_seq"]]["hash"]:
                        return False, "checkpoint_snapshot:%d" % seq
                elif kind == "vfc":
                    vb = e.get("vfc")
                    if not isinstance(vb, dict) \
                            or _vfc_hash(vb) != vb.get("vfc_hash"):
                        return False, "vfc_record:%d" % seq
                    vsig = bytes.fromhex(vb.get("sig", ""))
                    if not ed_checkvalid(vsig, _vfc_message(vb),
                                         self._public):
                        return False, "vfc_signature:%d" % seq
                running = e["hash"]
                spill.write(_spill_record(e))
            spill.flush()
            os.fsync(spill.fileno())
        finally:
            spill.close()
        # Coverage over the whole chain, exactly the full
        # verify's rule: any non-anchor entry beyond signed
        # coverage is an unverified tail. (A failure here is
        # reported as a catch-up failure so the full verify
        # renders the refusal in its own terms.)
        beyond = [e["seq"] for e in self._entries
                  if e["kind"] != "anchor"
                  and e["seq"] > signed_through]
        if beyond:
            return False, "beyond_coverage:%d" % beyond[0]
        return True, ""

    def _vfc_establish(self, st):
        """Establish the frontier from a full verify that just
        passed: rebuild the spill from the chain as it lies and
        mint the first (or next) VFC over the verified head.
        An empty chain arms the frontier in memory only — the
        first mint waits for the first entry worth attesting."""
        if not self._entries:
            return
        spill_path = os.path.join(self.path, VFC_SPILL_FILE)
        with open(spill_path, "wb") as f:
            for e in self._entries:
                f.write(_spill_record(e))
            f.flush()
            os.fsync(f.fileno())
        self._vfc_mint()

    def _spill_append(self, entry):
        """Append one fact record for an entry this session has
        itself sealed (and therefore verified). The spill is a
        cache of facts whose digest the VFC binds; it is never
        the only copy of anything, and a torn or short spill is
        a void frontier at the next open, rebuilt by the
        fallback — so appends are flushed, not fsynced, per
        seal; mints and opens fsync it whole."""
        p = os.path.join(self.path, VFC_SPILL_FILE)
        with open(p, "ab") as f:
            f.write(_spill_record(entry))
            f.flush()

    def _vfc_note_seal(self, entry, mint=True):
        """Frontier bookkeeping for one sealed entry: extend
        the spill, count toward the cadence, mint when due.
        Batch commits pass mint=False per entry and run the
        cadence check once, after the whole batch is in — a
        mint mid-batch would attest a head the spill does not
        yet fully record."""
        if not self._vfc_active():
            return
        self._spill_append(entry)
        if entry["kind"] != "vfc":
            self._vfc_since += 1
            if mint:
                self._vfc_cadence_check()

    def _vfc_cadence_check(self):
        if self._vfc_since >= self.vfc_every and self._entries:
            self._vfc_mint()

    def _vfc_mint(self):
        """Mint a verified-frontier checkpoint over the current
        head: build the record, seal it into the chain as an
        entry of kind "vfc", then write the external fast-path
        copy and witness the tip — locally, and (v12) at the
        remote witness when one is configured. The seal comes
        first, so a crash between the acts leaves a stale
        external copy the next open simply catches up from —
        never a record the chain does not carry."""
        if not self._entries:
            return None
        head = self._entries[-1]
        anchor = None
        for e in reversed(self._entries):
            if e["kind"] == "anchor":
                anchor = e
                break
        records = self._vfc_chain_records()
        if records:
            counter = records[-1][0] + 1
            prev_hash = _vfc_hash(records[-1][1])
        else:
            counter = 1
            prev_hash = GENESIS
        spill_path = os.path.join(self.path, VFC_SPILL_FILE)
        if not os.path.exists(spill_path):
            with open(spill_path, "wb") as f:
                for e in self._entries:
                    f.write(_spill_record(e))
                f.flush()
                os.fsync(f.fileno())
        body = {
            "store_id": self._vfc_store_id(create=True),
            "frontier_seq": head["seq"],
            "frontier_entry_hash": head["hash"],
            "signed_through_seq": anchor["covers_seq"]
            if anchor else 0,
            "coverage_anchor_hash": anchor["hash"]
            if anchor else GENESIS,
            "entry_count": head["seq"],
            "spill_digest": _spill_digest(spill_path,
                                          head["seq"]),
            "prev_vfc_hash": prev_hash,
            "vfc_counter": counter,
            "entry_seq": self._next_seq,
            "signer": self.signer,
        }
        body["vfc_hash"] = _vfc_hash(body)
        body["sig"] = ed_sign(_vfc_message(body), self._secret,
                              self._public).hex()
        entry = {"seq": body["entry_seq"], "ts": time.time(),
                 "kind": "vfc", "vfc": body, "prev": self._head}
        self._seal(entry, post=False)
        self._since_anchor += 1
        self._since_checkpoint += 1
        self._spill_append(entry)
        # The external copy is written before any further seal
        # can run the head check: at every seal boundary the
        # file on disk and this session's minted record agree.
        p = os.path.join(self.path, VFC_FILE)
        tmp = p + ".tmp-%d" % os.getpid()
        with open(tmp, "w") as f:
            json.dump(body, f)
            f.flush()
            os.fsync(f.fileno())
        os.rename(tmp, p)
        _fsync_dir(self.path)
        self._vfc_write_witness(body)
        # v12: the same tip is offered to the remote witness.
        # The offer never raises and never blocks the mint
        # beyond its timeout: a witness that is down leaves a
        # named record, not a failed seal.
        self._vfc_push_remote_witness(body)
        self._vfc_minted = body
        self._vfc_since = 0
        if self.signer is not None and self._anchor_due():
            self._seal_anchor()
        return body

    def vfc_tip(self):
        """The latest verified-frontier tip this session knows:
        the validated or minted VFC body, or None."""
        return dict(self._vfc_minted) if self._vfc_minted \
            else None

    def witness_vfc(self):
        """Witness the chain's latest VFC tip beside the store,
        now — the operator's deliberate act the rollback
        refusal names. Returns the tip written.

        This act writes only the external witness file; it
        never mutates the store, so it is open to a read-only
        handle — deliberately: a rolled-back store REFUSES
        writable opens, and re-witnessing is the recovery that
        refusal prescribes, so the recovery cannot itself
        require a writable open. The record witnessed is the
        chain's own latest sealed attestation, and it is
        witnessed only after passing the same validation a
        presented checkpoint must pass; a record that does
        not validate is refused by name, never witnessed."""
        records = self._vfc_chain_records()
        if not records:
            raise Fault("NO_VFC",
                        "store at %s carries no verified-"
                        "frontier checkpoint to witness"
                        % self.path)
        body = records[-1][1]
        why = self._vfc_validate(body)
        if why is not None:
            raise Fault("VFC_INVALID",
                        "the chain's latest verified-frontier "
                        "record at %s does not validate (%s); "
                        "refusing to witness it" % (self.path,
                                                    why))
        self._vfc_write_witness(body)
        # v12: the deliberate re-witness also offers the tip
        # to the remote witness, and the outcome rides in the
        # return. The remote book is monotonic: if it holds a
        # NEWER tip than this chain's, the offer is refused by
        # name (vfc_tip_regression) and the remote record
        # stands — re-witnessing cannot erase it from here.
        # That asymmetry is deliberate: the remote record is
        # resolved on the witness machine, or by restoring a
        # store copy that descends from it, never by a client
        # act on the store's machine.
        remote = self._vfc_push_remote_witness(body)
        return {"store_id": body["store_id"],
                "vfc_counter": body["vfc_counter"],
                "vfc_hash": body["vfc_hash"],
                "remote_witness": remote.get("last_result")
                if self.vfc_witness_url else "not_configured"}

    def _guard_check_head(self):
        """Before a seal: the chain on disk must still end at
        the head this session verified and has been extending.
        A foreign append, a suffix rewrite, or foreign torn
        bytes move that head; the seal refuses, before
        mutation, with the tail's fresh status."""
        try:
            last = _read_last_chain_entry(self.chain_path)
            torn = False
        except (ValueError, UnicodeDecodeError):
            scan = _scan_chain(self.chain_path)
            last = scan.entries[-1] if scan.entries else None
            torn = scan.torn_tail > 0
        if not self._entries:
            mismatch = last is not None or torn
        else:
            mismatch = torn or last is None \
                or last.get("hash") != self._head
        if mismatch:
            st = tail_status(self.path)
            if not st["tail_unverified"]:
                st["errors"] = st["errors"] + [{
                    "seq": st["head_seq"],
                    "code": "DISK_HEAD_MISMATCH",
                    "message": "the chain's on-disk head is "
                               "not the head this session "
                               "verified"}]
                st["tail_unverified"] = True
            raise UnverifiedTailRefusal(st)
        # v10: the frontier record on disk must still be the
        # one this session validated or minted. A replaced or
        # deleted vfc.json mid-session is the checkpoint-
        # rollback shape in miniature; the seal refuses on the
        # same terms as a moved head.
        if self._vfc_active() and self._vfc_minted is not None:
            cur = None
            try:
                with open(os.path.join(self.path, VFC_FILE)) as f:
                    cur = json.load(f)
            except Exception:
                cur = None
            if cur is None \
                    or cur.get("vfc_counter") \
                    != self._vfc_minted["vfc_counter"] \
                    or cur.get("vfc_hash") \
                    != self._vfc_minted["vfc_hash"]:
                st = tail_status(self.path)
                st["errors"] = st["errors"] + [{
                    "seq": st["head_seq"],
                    "code": "VFC_FILE_REPLACED",
                    "message": "the verified-frontier record "
                               "on disk is not the record this "
                               "session validated or minted"}]
                st["tail_unverified"] = True
                raise UnverifiedTailRefusal(st)

    # -- v9: hybrid anchoring (P3) -------------------------------

    def _anchor_due(self):
        """P3: an anchor is due at the FIRST of the entry bound,
        the unsigned-bytes bound, or the time bound. Entry and
        byte bounds are checked here, at write time, and hold
        unconditionally; the time bound is checked here too (a
        late write seals a stale window) and by the timer
        thread while the writer lives."""
        if self._since_anchor <= 0:
            return False
        if self.anchor_every \
                and self._since_anchor >= self.anchor_every:
            return True
        if self.anchor_bytes \
                and self._since_anchor_bytes >= self.anchor_bytes:
            return True
        if self.anchor_seconds and self._last_anchor_ts is not None \
                and time.time() - self._last_anchor_ts \
                >= self.anchor_seconds:
            return True
        return False

    def _anchor_timer_start(self):
        if self.signer is None or not self.anchor_seconds:
            return
        self._anchor_timer_stop = threading.Event()
        t = threading.Thread(target=self._anchor_timer_loop,
                             name="strata-anchor-timer",
                             daemon=True)
        self._anchor_timer = t
        t.start()

    def _anchor_timer_loop(self):
        """Seal the time-bound anchor while the writer lives,
        including while it idles — the one trigger no write
        arrives to check. Check-and-seal runs under the seal
        lock, and a batch in flight defers the anchor: an
        anchor never interrupts a batch's contiguous run."""
        stop = self._anchor_timer_stop
        while not stop.is_set():
            if self._last_anchor_ts is None \
                    or not self.anchor_seconds:
                wait = 1.0
            else:
                wait = self._last_anchor_ts \
                    + self.anchor_seconds - time.time()
                wait = min(max(wait, 0.05), 5.0)
            if stop.wait(wait):
                return
            try:
                with self._seal_lock:
                    if self._batch is not None \
                            or self._since_anchor <= 0:
                        continue
                    if time.time() - self._last_anchor_ts \
                            < self.anchor_seconds:
                        continue
                    self._seal_anchor()
            except Exception as e:      # recorded, never silent
                self._timer_error = e

    def _reconcile(self, scan):
        """The owner's hand clears scrap — and names what it cleared.

        Only uncommitted things are ever cleared, all uncommitted by
        the stated commit rule: a torn tail (bytes after the last
        complete line, including the lines of a batch that never
        sealed), payload temp files, payload files no committed
        entry names, and checkpoint snapshot files no committed
        checkpoint names. A fifth act completes an already committed
        expiry whose scrub a crash interrupted: the expiry is a
        sealed fact, removing the payload is its effect.
        """
        if scan.torn_tail is not None:
            with open(self.chain_path, "r+b") as f:
                f.truncate(scan.torn_tail["offset"])
                f.flush()
                os.fsync(f.fileno())
            self.recovered["torn_tail_bytes"] = scan.torn_tail["bytes"]
        live = {e["seq"] for e in self._entries
                if e["kind"] in ("put", "append")}
        if os.path.isdir(self.payload_dir):
            for name in sorted(os.listdir(self.payload_dir)):
                full = os.path.join(self.payload_dir, name)
                if name.startswith(".tmp-"):
                    os.unlink(full)
                    self.recovered["temp_files"].append(name)
                elif name.isdigit() and int(name) not in live:
                    os.unlink(full)
                    self.recovered["orphan_payloads"].append(int(name))
            _fsync_dir(self.payload_dir)
        live_snaps = {e["seq"] for e in self._entries
                      if e["kind"] == "checkpoint"}
        if os.path.isdir(self.checkpoint_dir):
            for name in sorted(os.listdir(self.checkpoint_dir)):
                full = os.path.join(self.checkpoint_dir, name)
                if name.startswith(".tmp-"):
                    os.unlink(full)
                    self.recovered["temp_checkpoints"].append(name)
                elif name.isdigit() and int(name) not in live_snaps:
                    os.unlink(full)
                    self.recovered["orphan_checkpoints"].append(
                        int(name))
            _fsync_dir(self.checkpoint_dir)
        expired = self._expired_map()
        for seq in sorted(expired):
            p = self._payload_path(seq)
            if os.path.exists(p):
                os.unlink(p)
                self.recovered["scrubs_completed"].append(seq)
        if self.recovered["scrubs_completed"]:
            _fsync_dir(self.payload_dir)
        # Complete a compaction whose scrub a crash interrupted:
        # the compact entry is sealed fact; the payload leaving is
        # its effect, finished here by the owner's hand.
        for seq in sorted(self._compacted_map()):
            p = self._payload_path(seq)
            if os.path.exists(p):
                os.unlink(p)
                self.recovered.setdefault(
                    "compact_scrubs_completed", []).append(seq)
        if self.recovered.get("compact_scrubs_completed"):
            _fsync_dir(self.payload_dir)
        if self._encrypted and os.path.isdir(self.keys_dir):
            # Complete any shred a crash interrupted (the expiry
            # sealed, the payload left, the key survived), and
            # clear wrapped keys no committed entry names — the
            # key-side twin of the orphan-payload rule.
            live = {e["seq"] for e in self._entries
                    if e["kind"] in ("put", "append")}
            changed = False
            for name in sorted(os.listdir(self.keys_dir)):
                full = os.path.join(self.keys_dir, name)
                if name.startswith(".tmp-"):
                    os.unlink(full)
                    changed = True
                elif name.isdigit():
                    seq = int(name)
                    if seq in expired:
                        os.unlink(full)
                        self.recovered["keys_shredded"].append(seq)
                        changed = True
                    elif seq not in live:
                        os.unlink(full)
                        self.recovered["orphan_keys"].append(seq)
                        changed = True
            if changed:
                _fsync_dir(self.keys_dir)
        # Segments (v5): the pending segment's scrap and the
        # scrubs a crash interrupted, completed by the owner's
        # hand like everything else here. A torn pending tail is
        # truncated; records naming no committed entry (a staged
        # batch that never sealed) are filtered out; expired or
        # compacted payloads still resident in a segment are
        # repacked out under a new manifest; segment files no
        # live manifest names (a repack's old file whose unlink a
        # crash interrupted, temp files) are removed as orphans.
        if os.path.isdir(self.segment_dir):
            if self._pending_torn:
                pp = self._seg_path(PENDING_SEGMENT)
                with open(pp, "r+b") as f:
                    f.truncate(self._pending_size
                               - self._pending_torn)
                    f.flush()
                    os.fsync(f.fileno())
                self.recovered["segment_torn_bytes"] = \
                    self._pending_torn
                self._pending_size -= self._pending_torn
                self._pending_torn = 0
            live = {e["seq"] for e in self._entries
                    if e["kind"] in ("put", "append")}
            dead = {s for (s, o, l) in self._pending_records
                    if s not in live}
            if dead:
                self._seg_rewrite_pending(drop=dead)
                self.recovered["segment_records_dropped"] = \
                    sorted(dead)
            gone = set(self._expired_map()) \
                | set(self._compacted_map())
            pend_gone = {s for (s, o, l) in self._pending_records
                         if s in gone}
            if pend_gone:
                self._seg_rewrite_pending(drop=pend_gone)
                self.recovered["segment_scrubs_completed"] = \
                    sorted(pend_gone)
            sealed_gone = {}
            for s in sorted(gone):
                loc = self._seg_map.get(s)
                if loc is not None and loc[0] != PENDING_SEGMENT:
                    sealed_gone.setdefault(loc[0], set()).add(s)
            for fname in sorted(sealed_gone):
                self._seg_repack(fname, sealed_gone[fname])
                self.recovered["segment_scrubs_completed"].append(
                    fname)
            superseded = {e["supersedes"] for e in self._entries
                          if e["kind"] == "segment"
                          and e.get("supersedes")}
            live_files = {e["file"] for e in self._entries
                          if e["kind"] == "segment"
                          and e["seq"] not in superseded}
            for name in sorted(os.listdir(self.segment_dir)):
                if name == PENDING_SEGMENT:
                    continue
                full = self._seg_path(name)
                if ".tmp-" in name:
                    os.unlink(full)
                elif name not in live_files:
                    os.unlink(full)
                    self.recovered["orphan_segments"].append(name)
            _fsync_dir(self.segment_dir)

    def _reindex(self):
        self._by_key = {}
        self._by_stream = {}
        self._expired = {}          # target_seq -> expire entry
        self._compacted = {}        # target_seq -> compact entry
        for e in self._entries:
            if e["kind"] == "put":
                self._by_key.setdefault(e["key"], []).append(e)
            elif e["kind"] == "append":
                lst = self._by_stream.setdefault(e["stream"], [])
                e = dict(e)
                e["position"] = len(lst)
                lst.append(e)
                # keep the canonical list pointing at the same dicts
                self._entries[e["seq"] - 1] = e
            elif e["kind"] == "expire":
                self._expired[e["target_seq"]] = e
            elif e["kind"] == "compact":
                for r in e["removed"]:
                    self._compacted[r["seq"]] = e
        self._head = self._entries[-1]["hash"] if self._entries else GENESIS
        self._next_seq = len(self._entries) + 1

    def _expired_map(self):
        return {e["target_seq"]: e for e in self._entries
                if e["kind"] == "expire"}

    # -- segment packing (v5) --------------------------------------
    # Payload bytes may live in segment files instead of one file
    # per payload. A segment file is a run of records,
    # [seq u64be][len u64be][bytes]. Records land first in the
    # PENDING segment (segments/pending.seg) — appended and
    # fsynced before the chain entry that names them seals, the
    # payload-first rule in packed form. When the pending segment
    # fills (or the store closes, or a checkpoint seals), a
    # `segment` chain entry seals a MANIFEST over it: the file is
    # renamed to segments/seg-<manifest seq>.seg and the entry
    # carries the file's hash and every record's offset/length.
    # Until its manifest seals, a pending record is found by
    # scanning record headers at open — the same trust shape as
    # checkpoints: a fast path that verify never uses.
    #
    # A payload leaves a sealed segment only by REPACK: the
    # segment is rewritten without the departing record and a new
    # manifest seals, superseding the old, before the old file is
    # unlinked. Expiry and compaction order their own receipts
    # first (the order is the proof), then repack — so the bytes
    # are gone, not tombstoned, and the manifest discipline is
    # what proves where they went.

    def _seg_path(self, name):
        return os.path.join(self.segment_dir, name)

    def _load_segments(self):
        self._seg_map = {}
        self._seg_manifests = {}
        self._pending_records = []
        self._pending_size = 0
        self._pending_torn = 0
        if not os.path.isdir(self.segment_dir):
            return
        live = {e["seq"] for e in self._entries
                if e["kind"] in ("put", "append")}
        for e in self._entries:
            if e["kind"] == "segment":
                self._seg_manifests[e["seq"]] = e
                for r in e["records"]:
                    self._seg_map[r["seq"]] = (
                        e["file"], r["offset"], r["len"])
        pp = self._seg_path(PENDING_SEGMENT)
        if os.path.exists(pp):
            records, torn = _scan_segment_file(pp)
            self._pending_torn = torn
            self._pending_size = os.path.getsize(pp)
            for (seq, off, ln) in records:
                if seq in live and seq not in self._seg_map:
                    self._seg_map[seq] = (PENDING_SEGMENT, off, ln)
                    self._pending_records.append((seq, off, ln))

    def _seg_read_record(self, fname, offset, length):
        p = self._seg_path(fname)
        if not os.path.exists(p):
            return None
        with open(p, "rb") as f:
            f.seek(offset)
            data = f.read(length)
        return data if len(data) == length else None

    def _seg_append(self, seq, data, sync=True):
        """Append one record to the pending segment. With
        sync=True the record and its directory are fsynced before
        returning — the caller seals the chain entry after, so a
        sealed receipt never names undurable bytes. With
        sync=False (a staged batch write) the fsync is deferred
        to the batch's seal, exactly as loose payloads defer."""
        os.makedirs(self.segment_dir, exist_ok=True)
        path = self._seg_path(PENDING_SEGMENT)
        off = self._pending_size + 16
        with open(path, "ab") as f:
            f.write(struct.pack(">QQ", seq, len(data)))
            f.write(data)
            f.flush()
            if sync:
                os.fsync(f.fileno())
        self._seg_map[seq] = (PENDING_SEGMENT, off, len(data))
        self._pending_records.append((seq, off, len(data)))
        self._pending_size += 16 + len(data)
        if sync:
            _fsync_dir(self.segment_dir)

    @_seal_locked
    def _seg_seal_pending(self):
        """Seal a manifest over the pending segment: rename the
        file to its manifest-seq name, hash it, seal the entry.
        Returns the manifest entry, or None when nothing pends."""
        if not self._pending_records:
            return None
        records = [{"seq": s, "offset": o, "len": l}
                   for (s, o, l) in self._pending_records]
        fname = "seg-%d.seg" % self._next_seq
        src = self._seg_path(PENDING_SEGMENT)
        dst = self._seg_path(fname)
        os.rename(src, dst)
        _fsync_dir(self.segment_dir)
        with open(dst, "rb") as f:
            seg_hash = _sha256(f.read())
        for r in records:
            self._seg_map[r["seq"]] = (fname, r["offset"], r["len"])
        self._pending_records = []
        self._pending_size = 0
        entry = {"seq": self._next_seq, "ts": time.time(),
                 "kind": "segment", "file": fname,
                 "records": records, "seg_hash": seg_hash,
                 "count": len(records), "prev": self._head}
        self._seal(entry)
        self._seg_manifests[entry["seq"]] = entry
        return dict(entry)

    def _seg_maybe_roll(self):
        if self._pending_records and (
                self._pending_size >= SEGMENT_TARGET_BYTES
                or len(self._pending_records)
                >= SEGMENT_TARGET_RECORDS):
            self._seg_seal_pending()

    def _seg_manifest_for_file(self, fname):
        for e in reversed(self._entries):
            if e["kind"] == "segment" and e["file"] == fname:
                return e
        return None

    def _seg_rewrite_pending(self, drop=frozenset()):
        """Rewrite the pending segment without the dropped
        records (rollback, scrub completion). No manifest attests
        the pending segment yet, so filtering it rewrites no
        testimony — the chain entries for dropped seqs are the
        expiry/compaction receipts or were never sealed at all."""
        keep = [(s, o, l) for (s, o, l) in self._pending_records
                if s not in drop]
        datas = []
        for (s, o, l) in keep:
            d = self._seg_read_record(PENDING_SEGMENT, o, l)
            if d is not None:
                datas.append((s, d))
        path = self._seg_path(PENDING_SEGMENT)
        tmp = path + ".tmp-%d" % os.getpid()
        records = []
        size = 0
        with open(tmp, "wb") as f:
            for (s, d) in datas:
                f.write(struct.pack(">QQ", s, len(d)))
                f.write(d)
                records.append((s, size + 16, len(d)))
                size += 16 + len(d)
            f.flush()
            os.fsync(f.fileno())
        os.rename(tmp, path)
        _fsync_dir(self.segment_dir)
        for (s, o, l) in self._pending_records:
            if s in drop:
                self._seg_map.pop(s, None)
        self._pending_records = records
        self._pending_size = size
        for (s, o, l) in records:
            self._seg_map[s] = (PENDING_SEGMENT, o, l)

    @_seal_locked
    def _seg_repack(self, fname, drop):
        """Rewrite a sealed segment without the dropped records
        and seal a new manifest superseding the old. The new file
        is durable and its manifest sealed BEFORE the old file is
        unlinked — a crash in between leaves the old file as
        named orphan scrap, never a gap."""
        man = self._seg_manifest_for_file(fname)
        if man is None:
            raise Fault("NO_SUCH_SEGMENT",
                        "no manifest names segment file %s" % fname)
        keep = [r for r in man["records"] if r["seq"] not in drop]
        datas = []
        for r in keep:
            d = self._seg_read_record(fname, r["offset"], r["len"])
            if d is None:
                raise IntegrityFault(
                    "SEGMENT_RECORD_MISSING",
                    "segment %s cannot produce record %d for its "
                    "repack; the store is damaged and the scrub "
                    "cannot complete" % (fname, r["seq"]))
            datas.append((r["seq"], d))
        newname = "seg-%d.seg" % self._next_seq
        tmp = self._seg_path(newname + ".tmp-%d" % os.getpid())
        records = []
        size = 0
        with open(tmp, "wb") as f:
            for (s, d) in datas:
                f.write(struct.pack(">QQ", s, len(d)))
                f.write(d)
                records.append({"seq": s, "offset": size + 16,
                                "len": len(d)})
                size += 16 + len(d)
            f.flush()
            os.fsync(f.fileno())
        os.rename(tmp, self._seg_path(newname))
        _fsync_dir(self.segment_dir)
        with open(self._seg_path(newname), "rb") as f:
            seg_hash = _sha256(f.read())
        for r in records:
            self._seg_map[r["seq"]] = (newname, r["offset"],
                                        r["len"])
        for s in drop:
            self._seg_map.pop(s, None)
        entry = {"seq": self._next_seq, "ts": time.time(),
                 "kind": "segment", "file": newname,
                 "records": records, "seg_hash": seg_hash,
                 "count": len(records), "supersedes": man["seq"],
                 "prev": self._head}
        self._seal(entry)
        self._seg_manifests[entry["seq"]] = entry
        old = self._seg_path(fname)
        if os.path.exists(old):
            os.unlink(old)
            _fsync_dir(self.segment_dir)
        return dict(entry)

    def _payload_exists(self, seq):
        return self._disk_payload_bytes(seq) is not None

    def _disk_payload_bytes(self, seq):
        """The payload bytes for seq exactly as they lie on disk
        (the envelope, for encrypted entries), from whichever
        layout holds them — segment first, then the loose file.
        None when no bytes lie anywhere."""
        loc = self._seg_map.get(seq)
        if loc is not None:
            return self._seg_read_record(loc[0], loc[1], loc[2])
        p = self._payload_path(seq)
        if not os.path.exists(p):
            return None
        with open(p, "rb") as f:
            return f.read()

    def _remove_payload_bytes(self, seq):
        """Make seq's payload bytes leave the disk, whichever
        layout holds them. Loose: unlink. Pending segment: filter
        in place (no manifest attests it yet). Sealed segment:
        repack without the record, under a new manifest. The
        caller seals its own receipt (expiry, compaction) FIRST —
        this is the scrub that follows it."""
        loc = self._seg_map.get(seq)
        if loc is None:
            p = self._payload_path(seq)
            if os.path.exists(p):
                os.unlink(p)
                _fsync_dir(self.payload_dir)
            return
        if loc[0] == PENDING_SEGMENT:
            self._seg_rewrite_pending(drop={seq})
        else:
            self._seg_repack(loc[0], {seq})

    @_seal_locked
    def pack_existing(self):
        """Migrate a loose-layout store to segment packing, as a
        sealed act: every loose payload is appended to segments
        in chain order, manifests seal over them in bounded
        chunks, a `pack` entry attests the migration (the seqs
        converted, the manifests that now hold them), and only
        then do the loose files leave the disk. Stores already
        packed are refused by name."""
        self._require_writable()
        self._require_no_batch("pack_existing")
        loose = []
        for e in self._entries:
            if e["kind"] in ("put", "append") \
                    and e["seq"] not in self._seg_map \
                    and os.path.exists(self._payload_path(e["seq"])):
                loose.append(e["seq"])
        if self._seg_manifests and not loose:
            raise Fault("ALREADY_PACKED",
                        "store at %s already keeps its payloads "
                        "in segments" % self.path)
        manifests = []
        chunk = []
        for seq in loose:
            with open(self._payload_path(seq), "rb") as f:
                data = f.read()
            self._seg_append(seq, data, sync=False)
            chunk.append(seq)
            if len(chunk) >= SEGMENT_TARGET_RECORDS:
                pp = self._seg_path(PENDING_SEGMENT)
                fd = os.open(pp, os.O_RDONLY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
                _fsync_dir(self.segment_dir)
                manifests.append(
                    self._seg_seal_pending()["seq"])
                chunk = []
        if chunk:
            pp = self._seg_path(PENDING_SEGMENT)
            fd = os.open(pp, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            _fsync_dir(self.segment_dir)
            manifests.append(self._seg_seal_pending()["seq"])
        entry = None
        if loose:
            entry = {"seq": self._next_seq, "ts": time.time(),
                     "kind": "pack", "converted": loose,
                     "segments": manifests, "prev": self._head}
            self._seal(entry)
            entry = dict(entry)
            for seq in loose:
                os.unlink(self._payload_path(seq))
            _fsync_dir(self.payload_dir)
        if not self._packed:
            self._packed = True
            self._write_store_meta()
        return entry

    def _write_store_meta(self):
        meta = {"version": 1, "signing": self.signing_mode,
                "pack": bool(self._packed)}
        if self._store_meta.get("store_id"):
            # v10: the store's identity fingerprint, once bound,
            # is carried forward by every meta rewrite.
            meta["store_id"] = self._store_meta["store_id"]
        tmp = os.path.join(self.path,
                           STORE_FILE + ".tmp-%d" % os.getpid())
        with open(tmp, "w") as f:
            json.dump(meta, f)
            f.flush()
            os.fsync(f.fileno())
        os.rename(tmp, os.path.join(self.path, STORE_FILE))
        _fsync_dir(self.path)

    def close(self):
        # v9: stop the anchoring timer before the close-time
        # anchor seals the tail. (A timer anchor racing the
        # close would be serialized by the seal lock regardless;
        # a stopped timer is the cleaner order.)
        if self._anchor_timer_stop is not None:
            self._anchor_timer_stop.set()
        if self._anchor_timer is not None:
            self._anchor_timer.join(timeout=5.0)
            self._anchor_timer = None
        # A writable packed store seals its pending segment on a
        # clean close, so a quiesced store's payloads are all
        # under manifests. Then the signed store anchors its tail,
        # so the anchor attests the manifest too.
        if self.writable and self._batch is None \
                and self._pending_records:
            try:
                self._seg_seal_pending()
            except Exception as e:      # recorded, never silent
                if self.close_error is None:
                    self.close_error = e
        # v10: a clean close mints the frontier checkpoint
        # BEFORE the close-time anchor below, so the anchor
        # seals over the vfc entry itself — a vfc entry left
        # past the last anchor would be an unverified tail of
        # one, and the store would refuse its own next open.
        # The mint attests the head as it stands; the anchor
        # then extends coverage over the attestation. A store
        # this session never wrote to has nothing new to
        # attest and mints nothing.
        if self.writable and self._batch is None \
                and self._vfc_active() and self._entries \
                and self._vfc_since > 0:
            try:
                self._vfc_mint()
            except Exception as e:      # recorded, never silent
                if self.close_error is None:
                    self.close_error = e
        # A writable signed store anchors its tail on a clean close,
        # so a quiesced store carries no unsigned tail. A failure to
        # anchor never masks the close; it is recorded, not hidden.
        if self.writable and self.signer is not None \
                and self._batch is None and self._entries \
                and self._since_anchor > 0:
            try:
                self.anchor()
            except Exception as e:      # recorded, never silent
                self.close_error = e
        if self._lock_fd is not None:
            fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
            os.close(self._lock_fd)
            self._lock_fd = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # -- low-level append -------------------------------------------------

    def _payload_path(self, seq):
        return os.path.join(self.payload_dir, str(seq))

    def _require_writable(self):
        if not self.writable:
            raise Fault("READ_ONLY", "store opened read-only")

    def _require_no_batch(self, what):
        if self._batch is not None:
            raise Fault("BATCH_ACTIVE",
                        "%s cannot run while a batch is open; commit "
                        "or roll back the batch first" % what)

    def _seal(self, entry, post=True):
        """Append one entry to the chain and fsync. THE COMMIT POINT:
        when this returns, the entry is committed and can never be
        lost; before it, nothing about the entry happened.

        v9: the seal is the write boundary. Under the seal lock,
        the on-disk head is re-checked against the head this
        session verified before anything is appended — a chain
        whose head moved under the session is never extended."""
        with self._seal_lock:
            self._guard_check_head()
            return self._seal_inner(entry, post=post)

    def _seal_inner(self, entry, post=True):
        entry["hash"] = _entry_hash(entry)
        line = json.dumps(entry, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False).encode("utf-8") + b"\n"
        with open(self.chain_path, "ab") as f:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())
        self._entries.append(entry)
        self._head = entry["hash"]
        self._next_seq = entry["seq"] + 1
        if post:
            self._after_seal(entry)
        return entry

    def _after_seal(self, entry):
        """Anchor/checkpoint bookkeeping after any seal. Emission
        order matters: a due checkpoint seals first, then a due
        anchor, so the anchor attests the checkpoint too."""
        # v10: the frontier note runs FIRST, before any
        # emission — the spill must record this entry before a
        # cadence mint (here, or inside an emission's own note)
        # can attest a head that includes it.
        self._vfc_note_seal(entry)
        if entry["kind"] != "anchor":
            self._since_anchor += 1
            self._since_anchor_bytes += entry.get(
                "payload_len", 0) or 0
        if entry["kind"] != "checkpoint":
            self._since_checkpoint += 1
        if self.auto_checkpoint \
                and self._since_checkpoint >= self.auto_checkpoint \
                and entry["kind"] != "checkpoint":
            self.checkpoint()
        if self.signer is not None and entry["kind"] != "anchor" \
                and self._anchor_due():
            self._seal_anchor()
        self._seg_maybe_roll()

    @_seal_locked
    def _seal_anchor(self):
        covers = self._entries[-1]
        sig = ed_sign(_anchor_message(self.signer, covers["seq"],
                                      covers["hash"]),
                      self._secret, self._public)
        entry = {"seq": self._next_seq, "ts": time.time(),
                 "kind": "anchor", "covers_seq": covers["seq"],
                 "head": covers["hash"], "signer": self.signer,
                 "sig": sig.hex(), "prev": self._head}
        self._seal(entry, post=False)
        self._since_anchor = 0
        self._since_anchor_bytes = 0
        self._last_anchor_ts = entry["ts"]
        self._since_checkpoint += 1
        # mint=False: an anchor never triggers a mint from
        # inside its own seal (the timer thread seals anchors);
        # the cadence is served at the next ordinary seal.
        self._vfc_note_seal(entry, mint=False)
        return entry

    def anchor(self):
        """Seal a signed anchor over the current head, now. The
        receipt that says: this chain, up to this entry, is mine."""
        self._require_writable()
        self._require_no_batch("anchor")
        if self.signer is None:
            raise Fault("UNSIGNED_STORE",
                        "store at %s has no identity; create it with "
                        "sign=True (or add identity.json) to anchor"
                        % self.path)
        if not self._entries:
            raise Fault("NOTHING_TO_ANCHOR", "the chain is empty")
        return dict(self._seal_anchor())

    # -- witnessed heads (v5) ---------------------------------------
    # A signed store's head, stated as a small signed object —
    # the same statement bindings/replication.py defined for a
    # peer box — can also be anchored at the Eri verify registry,
    # which keeps a monotonic book of the statements it has been
    # given (one per signer, only ever advancing). The registry
    # judges the statement's signature when it records it; the
    # store judges it again when it reads it back. Neither trusts
    # the other's say-so.

    def export_head_statement(self):
        """The signed head statement for this store: signer,
        entry count, signed_through, and the hash of the entry
        the last anchor attests — signed under the store's own
        key. Refuses an unsigned store and a store with no
        anchor yet: there is nothing signed to state."""
        if self.signer is None or self._secret is None:
            raise Fault("UNSIGNED_STORE",
                        "store at %s has no signing key in hand; "
                        "only a signed store can state its head"
                        % self.path)
        signed_through = 0
        head = GENESIS
        for e in self._entries:
            if e["kind"] == "anchor":
                signed_through = e["covers_seq"]
                head = e["head"]
        if signed_through == 0:
            raise Fault("NO_ANCHOR",
                        "store at %s has no signed anchor yet; "
                        "seal one (anchor()) before stating its "
                        "head" % self.path)
        stmt = {"signer": self.signer,
                "entries": len(self._entries),
                "signed_through": signed_through,
                "head": head,
                "exported_at": time.time()}
        stmt["sig"] = ed_sign(_head_stmt_message(stmt),
                              self._secret, self._public).hex()
        return stmt

    def _registry_url(self, registry_url):
        return (registry_url
                or os.environ.get("STRATA_REGISTRY_URL")
                or DEFAULT_REGISTRY_URL).rstrip("/")

    def anchor_head(self, registry_url=None):
        """Export this store's head statement and record it at
        the Eri verify registry (POST /anchor). Returns the
        registry's answer. A refusal or an unreachable registry
        faults by name — anchoring that did not happen is never
        reported as anchoring that did."""
        stmt = self.export_head_statement()
        url = self._registry_url(registry_url)
        body = json.dumps({"statement": stmt,
                           "pubkey": self._public.hex()}).encode(
                               "utf-8")
        req = urllib.request.Request(
            url + "/anchor", data=body, method="POST",
            headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")
            raise Fault("REGISTRY_REFUSED",
                        "the registry at %s refused the head "
                        "statement (HTTP %d): %s"
                        % (url, e.code, detail))
        except Exception as e:
            raise Fault("REGISTRY_UNREACHABLE",
                        "the registry at %s did not answer: %s"
                        % (url, e))

    def _judge_anchor(self, registry_url, pk, entries,
                      local_valid):
        """Judge this store against the head statement the
        registry holds for its signer. Returns (anchored_valid,
        info) — the witness's word beside the local verdict,
        never merged into it. The failure names are the product:
        UNWITNESSED (no witness could be asked), ANCHOR_MISSING
        (the witness holds nothing for this signer),
        ANCHOR_SIGNATURE_INVALID (what it holds does not judge
        as this signer's statement), HEAD_BEYOND_ANCHOR (the
        held statement attests a position this copy does not
        hold — the tail-truncation shape, caught)."""
        info = {"status": None, "held": None,
                "registry": self._registry_url(registry_url)}
        if self.signer is None or pk is None:
            info["status"] = "ANCHOR_MISSING"
            info["detail"] = "the store is unsigned; no signer " \
                             "exists for a registry to hold a " \
                             "statement for"
            return False, info
        url = info["registry"]
        try:
            with urllib.request.urlopen(
                    url + "/anchor/" + self.signer,
                    timeout=10) as r:
                held = json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                info["status"] = "ANCHOR_MISSING"
                info["detail"] = "the registry holds no head " \
                                 "statement for %s" % self.signer
            else:
                info["status"] = "UNWITNESSED"
                info["detail"] = "the registry answered HTTP %d" \
                                 % e.code
            return False, info
        except Exception as e:
            info["status"] = "UNWITNESSED"
            info["detail"] = "the registry did not answer: %s" % e
            return False, info
        stmt = held.get("statement") or {}
        info["held"] = stmt
        try:
            sig = bytes.fromhex(stmt.get("sig", ""))
        except Exception:
            sig = b""
        if stmt.get("signer") != self.signer or not ed_checkvalid(
                sig, _head_stmt_message(stmt), pk):
            info["status"] = "ANCHOR_SIGNATURE_INVALID"
            info["detail"] = "the statement the registry holds " \
                             "does not verify as a statement of " \
                             "%s under the key in hand" % self.signer
            return False, info
        st = stmt["signed_through"]
        local_st = 0
        for e in entries:
            if e["kind"] == "anchor":
                local_st = max(local_st, e["covers_seq"])
        if st > local_st:
            info["status"] = "HEAD_BEYOND_ANCHOR"
            info["detail"] = "the registry holds a statement " \
                             "attesting a signed position at " \
                             "entry %d; this copy's own chain " \
                             "carries signatures only through " \
                             "entry %d — the anchor that attested " \
                             "the held head is gone from this " \
                             "copy (the tail-truncation shape)" \
                             % (st, local_st)
            return False, info
        if st > len(entries):
            info["status"] = "HEAD_BEYOND_ANCHOR"
            info["detail"] = "the registry holds a statement " \
                             "attesting %d entries (head at %d); " \
                             "this copy holds %d entries — its " \
                             "tail is gone" % (stmt["entries"], st,
                                               len(entries))
            return False, info
        if entries[st - 1]["hash"] != stmt["head"]:
            info["status"] = "HEAD_BEYOND_ANCHOR"
            info["detail"] = "the entry at the held statement's " \
                             "position %d carries a different " \
                             "hash than the statement attests" % st
            return False, info
        info["status"] = "AGREES"
        info["detail"] = "the registry's held statement matches " \
                         "this chain at entry %d" % st
        return bool(local_valid), info

    @_seal_locked
    def checkpoint(self):
        """Seal a checkpoint: a snapshot of all entry metadata up to
        the current head, its hash sealed into the chain. Future
        opens may start from it; full verify recomputes it."""
        self._require_writable()
        self._require_no_batch("checkpoint")
        if self._pending_records:
            # A checkpoint's snapshot should describe a quiesced
            # layout: seal the pending segment's manifest first,
            # so the snapshot covers it.
            self._seg_seal_pending()
        if not self._entries:
            raise Fault("NOTHING_TO_CHECKPOINT", "the chain is empty")
        covers_seq = self._entries[-1]["seq"]
        snap = _snapshot_bytes(self._entries, covers_seq)
        seq = self._next_seq
        os.makedirs(self.checkpoint_dir, exist_ok=True)
        tmp = os.path.join(self.checkpoint_dir,
                           ".tmp-%d-%d" % (seq, os.getpid()))
        with open(tmp, "wb") as f:
            f.write(snap)
            f.flush()
            os.fsync(f.fileno())
        os.rename(tmp, os.path.join(self.checkpoint_dir, str(seq)))
        _fsync_dir(self.checkpoint_dir)
        entry = {"seq": seq, "ts": time.time(), "kind": "checkpoint",
                 "covers_seq": covers_seq, "covers_head": self._head,
                 "snapshot_hash": _sha256(snap),
                 "snapshot_len": len(snap), "prev": self._head}
        self._seal(entry, post=False)
        self._since_checkpoint = 0
        self._since_anchor += 1
        self._vfc_note_seal(entry, mint=False)
        # the seal above skipped _after_seal; run the anchor rule now
        if self.signer is not None and self._anchor_due():
            self._seal_anchor()
        return dict(entry)

    # -- encryption (v3) ------------------------------------------------
    # The master key is the store's confidentiality boundary and it
    # never touches the store's disk: it arrives via the
    # environment variable the encryption.json marker names. What
    # lives on disk per record is only a WRAPPED record key.

    def _require_master_key(self, what):
        if self._master_key is None:
            raise Fault(
                "ENCRYPTION_KEY_MISSING",
                "store at %s is encrypted and %s needs its master "
                "key; set %s (hex, 32 bytes) in the environment"
                % (self.path, what, self._key_env))
        return self._master_key

    def _key_path(self, seq):
        return os.path.join(self.keys_dir, str(seq))

    def _new_record_key(self, seq):
        """Mint a record key for seq, wrap it under the master key,
        and write keys/<seq> (temp + rename + fsync, mode 0600)
        BEFORE the payload that uses it — the payload-first rule,
        one level down."""
        master = self._require_master_key("writing an encrypted "
                                           "payload")
        record_key = secrets.token_bytes(32)
        blob = _wrap_key(master, record_key, seq)
        os.makedirs(self.keys_dir, exist_ok=True)
        tmp = os.path.join(self.keys_dir,
                           ".tmp-%d-%d" % (seq, os.getpid()))
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                     0o600)
        try:
            os.write(fd, blob)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(tmp, self._key_path(seq))
        _fsync_dir(self.keys_dir)
        return record_key

    def _record_key(self, seq):
        self._require_master_key("reading an encrypted payload")
        p = self._key_path(seq)
        if not os.path.exists(p):
            raise Fault(
                "RECORD_KEY_MISSING",
                "no record key for entry %d — it was shredded at "
                "expiry, or the key file is lost" % seq)
        with open(p, "rb") as f:
            blob = f.read()
        # Normally exactly one master is in hand. During a key
        # rotation's dual-key window there are two, and a record
        # key may be wrapped under either; try each in turn and
        # let the last failure speak.
        last = None
        for master in self._master_keys:
            try:
                return _unwrap_key(master, blob, seq)
            except Fault as fe:
                last = fe
        raise last

    def _shred_record_key(self, seq):
        p = self._key_path(seq)
        if os.path.exists(p):
            os.unlink(p)
            _fsync_dir(self.keys_dir)

    @_seal_locked
    def rotate_master_key(self, new_master):
        """Re-wrap every live record key under a NEW master key.
        Payloads are never re-encrypted — only the 32-byte record
        keys change envelopes — so rotation is O(keys), not
        O(data), and the chain's payload hashes are untouched.

        THE DUAL-KEY WINDOW, stated precisely. The act seals a
        `keyrotate` entry with phase "begin" (from_key, to_key,
        record count) BEFORE any key file moves, and one with
        phase "done" after all of them have. Between the two:
          * each record key is wrapped under the OLD master or
            the NEW one, file by file — there is no instant at
            which the store is wholly under either;
          * reading EVERY record therefore requires BOTH keys
            (the new one in the key env var, the old one in
            <KEY_ENV>_PREV — unwrapping tries current, then
            previous);
          * a crash leaves exactly this state, and verify names
            it: a `keyrotate` begin with no done is the warning
            KEY_ROTATION_INCOMPLETE, never a silent condition.
        Finishing an interrupted rotation is calling this again
        with the same target key (files already under the target
        are detected and skipped); reversing it is calling it
        with the old key as the target. After "done" seals, the
        old key alone opens nothing: every unwrap under it fails
        RECORD_KEY_UNWRAP_FAILED, by name. At resume time the
        environment names the NEW key as the current one and the
        old one in <KEY_ENV>_PREV — the open begin entry in the
        chain is what tells this method the call is a resume
        (travelling from the previous key to the current one)
        rather than a rotation to itself.

        The home-grown encryption construction stays named as
        unreviewed (see the v3 section); rotation changes key
        custody, not the construction's pedigree."""
        self._require_writable()
        self._require_no_batch("rotate_master_key")
        if not self._encrypted:
            raise Fault("NOT_ENCRYPTED",
                        "store at %s is not encrypted; there is "
                        "no master key to rotate" % self.path)
        old = self._require_master_key("rotating the master key")
        if not isinstance(new_master, (bytes, bytearray)) \
                or len(new_master) != 32:
            raise Fault("ENCRYPTION_KEY_INVALID",
                        "the new master key must be exactly 32 "
                        "bytes")
        new_master = bytes(new_master)
        # An interrupted rotation toward THIS target, with the
        # old key still in hand as the previous key, is a RESUME,
        # not a rotation to itself: the environment may already
        # name the new key as current (that is how the operator
        # reopens the store), while some record keys still sit
        # under the old one. The open begin entry is the state's
        # own record of which way the act was travelling.
        pending = None
        for e in reversed(self._entries):
            if e["kind"] == "keyrotate":
                if e.get("phase") == "begin":
                    pending = e
                break
        resume = (pending is not None
                  and pending.get("to_key")
                  == _master_key_id(new_master)
                  and self._prev_master_key is not None
                  and pending.get("from_key")
                  == _master_key_id(self._prev_master_key))
        if _master_key_id(new_master) == _master_key_id(old) \
                and not resume:
            raise Fault("SAME_MASTER_KEY",
                        "the new master key is the current one; "
                        "rotation to itself is not an act")
        if resume:
            old = self._prev_master_key
        expired = self._expired_map()
        compacted = self._compacted_map()
        live = [e["seq"] for e in self._entries
                if e["kind"] in ("put", "append") and e.get("enc")
                and e["seq"] not in expired
                and e["seq"] not in compacted
                and os.path.exists(self._key_path(e["seq"]))]
        if not resume:
            begin = {"seq": self._next_seq, "ts": time.time(),
                     "kind": "keyrotate", "phase": "begin",
                     "from_key": _master_key_id(old),
                     "to_key": _master_key_id(new_master),
                     "records": len(live), "prev": self._head}
            self._seal(begin)
        rewrapped = 0
        for seq in live:
            kp = self._key_path(seq)
            with open(kp, "rb") as f:
                blob = f.read()
            try:
                _unwrap_key(new_master, blob, seq)
                continue     # already under the target (a resume)
            except Fault:
                pass
            record_key = _unwrap_key(old, blob, seq)
            new_blob = _wrap_key(new_master, record_key, seq)
            tmp = kp + ".tmp-%d" % os.getpid()
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                         0o600)
            try:
                os.write(fd, new_blob)
                os.fsync(fd)
            finally:
                os.close(fd)
            os.rename(tmp, kp)
            rewrapped += 1
        _fsync_dir(self.keys_dir)
        fin = {"seq": self._next_seq, "ts": time.time(),
               "kind": "keyrotate", "phase": "done",
               "from_key": _master_key_id(old),
               "to_key": _master_key_id(new_master),
               "records": len(live), "rewrapped": rewrapped,
               "prev": self._head}
        self._seal(fin)
        # This session now holds the new master; the old one
        # stays in hand as the previous key, so the session's own
        # reads keep working across the boundary it just made.
        self._prev_master_key = old
        self._master_key = new_master
        self._master_keys = [new_master, old]
        return dict(fin)

    def _write_payload(self, seq, data: bytes, sync=True):
        """Payload first, via temp + rename, so a payload is never
        half-visible. The chain entry that names it is sealed
        after; a payload with no entry is uncommitted scrap. With
        sync=True (the v1 path) the payload and its directory are
        fsynced here. With sync=False (a staged batch write) the
        fsyncs are deferred to the batch's seal, which fsyncs every
        staged payload BEFORE it fsyncs the chain — the commit
        invariant (a sealed receipt's payload is durable) is
        preserved; only the timing moves."""
        if self._encrypted:
            # The entry's payload_hash stays over the PLAINTEXT
            # (the hash testimony attests); what lands on disk is
            # the sealed envelope under a fresh record key.
            record_key = self._new_record_key(seq)
            data = _enc_seal(record_key, data, seq)
        if self._packed:
            # Packed layout: the record is appended to the pending
            # segment (fsynced per the sync flag) instead of
            # written to its own file. A manifest seals over it
            # later; until then the open-scan finds it.
            self._seg_append(seq, data, sync=sync)
            return
        tmp = os.path.join(self.payload_dir,
                           ".tmp-%d-%d" % (seq, os.getpid()))
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            if sync:
                os.fsync(f.fileno())
        os.rename(tmp, self._payload_path(seq))
        if sync:
            _fsync_dir(self.payload_dir)

    # -- payload cache ----------------------------------------------------
    # The cache holds ONLY bytes whose hash matched their sealed
    # payload_hash at load time — a cached read is provably the
    # sealed read. Tampered disk bytes never enter it, and verify()
    # never reads through it: the audit always walks the disk.

    def _cache_store(self, seq, data):
        if self._cache_limit <= 0 or len(data) > self._cache_limit:
            return
        old = self._cache.pop(seq, None)
        if old is not None:
            self._cache_used -= len(old)
        while self._cache_used + len(data) > self._cache_limit \
                and self._cache:
            _s, evicted = self._cache.popitem(last=False)
            self._cache_used -= len(evicted)
        self._cache[seq] = data
        self._cache_used += len(data)

    def _cache_evict(self, seq):
        old = self._cache.pop(seq, None)
        if old is not None:
            self._cache_used -= len(old)

    def cache_stats(self):
        return {"hits": self._cache_hits, "misses": self._cache_misses,
                "entries": len(self._cache), "bytes": self._cache_used,
                "limit": self._cache_limit,
                "disk_hits": self._dc_hits,
                "disk_misses": self._dc_misses,
                "disk_drops": self._dc_drops,
                "disk_entries": len(self._dc_index),
                "disk_bytes": self._dc_used,
                "disk_limit": self._dc_limit}

    # -- persistent disk cache (v5) ---------------------------------
    # The in-memory cache dies with the process; this one survives
    # it. cache/cache.bin is an append-only run of records,
    # [payload_hash 64 hex][flags 1][len u64be][bytes], keyed by
    # the SEALED payload hash. The flag says what the bytes are:
    # 1 = the hashed bytes themselves (plain stores — the entry
    # self-verifies against its key), 0 = an encryption envelope
    # FOR the hashed plaintext (encrypted stores — the entry is
    # judged by the envelope's own tag and the plaintext hash
    # when opened, and a failure there drops it the same way). The trust shape is the point: bytes are served
    # only after they hash to the key they were fetched under, so
    # the cache needs no trust of its own — a poisoned entry fails
    # its own hash, is dropped (counted, and tombstoned when this
    # process may write), and the payload is refetched from the
    # store itself. What the cache holds is exactly the bytes that
    # lie on disk in the payloads — envelopes for encrypted
    # stores, never plaintext the store itself does not hold —
    # and expiry/compaction tombstone a record when its payload
    # departs, so a cache copy never resurrects a provably
    # deleted value. The cache is a copy, never the only one:
    # every byte in it also lies in the store it caches.
    #
    # Writes to the cache happen only on a WRITABLE open (the
    # owner's hand stocks it); a read-only open reads an existing
    # cache but never writes one. Eviction is LRU over the index;
    # the file is rewritten when eviction would leave it holding
    # more than the limit in dead bytes.

    def _dc_dir(self):
        return os.path.join(self.path, CACHE_DIR)

    def _dc_file(self):
        return os.path.join(self._dc_dir(), CACHE_FILE)

    def _disk_cache_open(self):
        self._dc_index = OrderedDict()
        self._dc_used = 0
        if self._dc_limit <= 0:
            return
        p = self._dc_file()
        if not os.path.exists(p):
            return
        size = os.path.getsize(p)
        off = 0
        with open(p, "rb") as f:
            while off + 73 <= size:
                hdr = f.read(73)
                if len(hdr) < 73:
                    break
                try:
                    h = hdr[:64].decode("ascii")
                    ln = int.from_bytes(hdr[65:73], "big")
                    int(h, 16)
                except Exception:
                    break
                if ln > size - off - 73:
                    break        # torn tail: later bytes are scrap
                if h != "0" * 64:
                    if h in self._dc_index:
                        _o, old_ln = self._dc_index.pop(h)
                        self._dc_used -= old_ln
                    self._dc_index[h] = (off, ln)
                    self._dc_used += ln
                f.seek(ln, 1)
                off += 73 + ln

    def _dc_get(self, payload_hash):
        """Verified bytes for payload_hash from the disk cache,
        or None. An entry whose bytes do not hash to its key is
        poison: dropped (counted; tombstoned if writable) and
        reported as a miss, so the caller refetches from the
        store — the poison is never served."""
        if self._dc_limit <= 0 or payload_hash in self._dc_dead:
            return None
        loc = self._dc_index.get(payload_hash)
        if loc is None:
            self._dc_misses += 1
            return None
        off, ln = loc
        try:
            with open(self._dc_file(), "rb") as f:
                f.seek(off + 64)
                flag = f.read(1)
                f.seek(off + 73)
                data = f.read(ln)
        except OSError:
            flag, data = b"", b""
        if len(data) != ln or (flag == b"\x01"
                               and _sha256(data) != payload_hash):
            self._dc_drops += 1
            self._dc_dead.add(payload_hash)
            self._dc_index.pop(payload_hash, None)
            self._dc_used -= ln
            if self.writable:
                self._dc_tombstone(payload_hash,
                                    known_loc=(off, ln))
            return None
        self._dc_hits += 1
        self._dc_index.move_to_end(payload_hash)
        return data

    def _dc_put(self, payload_hash, data, hashed_bytes=True):
        """Stock the cache with bytes the caller has verified:
        for a plain entry the bytes themselves, hash-checked
        against payload_hash; for an encrypted entry the envelope
        bytes, whose opening the caller has just verified.
        Writable opens only."""
        if self._dc_limit <= 0 or not self.writable \
                or payload_hash in self._dc_index \
                or payload_hash in self._dc_dead \
                or len(data) > self._dc_limit:
            return
        while self._dc_used + len(data) > self._dc_limit \
                and self._dc_index:
            _h, (_o, evicted) = self._dc_index.popitem(last=False)
            self._dc_used -= evicted
        os.makedirs(self._dc_dir(), exist_ok=True)
        p = self._dc_file()
        # If eviction (or tombstones) left the file much larger
        # than the live bytes, compact it before appending.
        if os.path.exists(p) and os.path.getsize(p) \
                > self._dc_limit + 73 + self._dc_used:
            self._dc_rewrite()
        off = os.path.getsize(p) if os.path.exists(p) else 0
        with open(p, "ab") as f:
            f.write(payload_hash.encode("ascii"))
            f.write(b"\x01" if hashed_bytes else b"\x00")
            f.write(len(data).to_bytes(8, "big"))
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        self._dc_index[payload_hash] = (off, len(data))
        self._dc_used += len(data)

    def _dc_rewrite(self):
        """Rewrite cache.bin holding only the live index entries
        (LRU order preserved), dropping evicted and tombstoned
        bytes. The rewrite is temp + rename; a crash leaves
        either the old file or the new one, both self-judging."""
        p = self._dc_file()
        if not os.path.exists(p):
            return
        live = list(self._dc_index.items())
        tmp = p + ".tmp-%d" % os.getpid()
        new_index = OrderedDict()
        used = 0
        with open(p, "rb") as src, open(tmp, "wb") as out:
            off = 0
            for h, (o, ln) in live:
                src.seek(o + 64)
                flag = src.read(1)
                src.seek(o + 73)
                data = src.read(ln)
                if len(data) != ln or (flag == b"\x01"
                                       and _sha256(data) != h):
                    continue
                out.write(h.encode("ascii"))
                out.write(flag if flag in (b"\x00", b"\x01")
                          else b"\x01")
                out.write(ln.to_bytes(8, "big"))
                out.write(data)
                new_index[h] = (off, ln)
                used += ln
                off += 73 + ln
            out.flush()
            os.fsync(out.fileno())
        os.rename(tmp, p)
        _fsync_dir(self._dc_dir())
        self._dc_index = new_index
        self._dc_used = used

    def _dc_tombstone(self, payload_hash, known_loc=None):
        """Destroy a cache record in place: its hash and bytes are
        zeroed in the file, so the value the record held appears
        nowhere — the cache-side act of provable deletion. The
        record's length stays, so the file still scans."""
        loc = known_loc or self._dc_index.get(payload_hash)
        self._dc_index.pop(payload_hash, None)
        if loc is not None:
            self._dc_used -= loc[1]
        self._dc_dead.add(payload_hash)
        if not self.writable or loc is None:
            return
        p = self._dc_file()
        if not os.path.exists(p):
            return
        off, ln = loc
        with open(p, "r+b") as f:
            f.seek(off)
            f.write(b"\x00" * (73 + ln))
            f.flush()
            os.fsync(f.fileno())

    def _read_payload(self, entry):
        seq = entry["seq"]
        if self._cache_limit > 0 and seq in self._cache:
            self._cache_hits += 1
            self._cache.move_to_end(seq)
            return self._cache[seq]
        self._cache_misses += 1
        raw = self._dc_get(entry["payload_hash"])
        from_cache = raw is not None
        if raw is None:
            raw = self._disk_payload_bytes(seq)
            if raw is None:
                return None
        try:
            data = raw
            if entry.get("enc"):
                # Encrypted at rest: the bytes are an envelope.
                # Opening needs the record key (hence a master
                # key); a key that is gone faults by name, never
                # a silent empty read. Only tag-verified plaintext
                # whose hash matches the seal may enter the cache.
                data = _enc_open(self._record_key(seq), raw, seq)
        except Fault:
            if from_cache:
                # The cache served bytes that do not open: poison,
                # by construction detected. Drop the record and
                # let the store's own bytes be judged instead.
                self._dc_tombstone(entry["payload_hash"])
                return self._read_payload(entry)
            raise
        if _sha256(data) == entry["payload_hash"]:
            self._cache_store(seq, data)
            if not from_cache:
                # Stock the disk cache with the DISK bytes (the
                # envelope, for encrypted entries) — the same
                # bytes a cold process would otherwise re-read
                # from the payload's own file.
                self._dc_put(entry["payload_hash"], raw,
                             hashed_bytes=not entry.get("enc"))
        elif from_cache:
            self._dc_tombstone(entry["payload_hash"])
            return self._read_payload(entry)
        return data

    # -- writes -----------------------------------------------------------

    @_seal_locked
    def put(self, key, value, ttl=None, retain_until=None, sync=False):
        self._require_writable()
        # v9: refuse before the payload write, not only at the
        # seal — a refused put leaves no trace in the store.
        self._guard_check_head()
        if self._batch is not None:
            if sync:
                # An explicit durability demand flushes the batch,
                # then takes the ordinary v1 path.
                self.commit_batch()
            else:
                return self._stage("put", key, value, ttl, retain_until)
        data = _as_bytes(value)
        seq = self._next_seq
        self._write_payload(seq, data)
        entry = {"seq": seq, "ts": time.time(), "kind": "put",
                 "key": key, "payload_hash": _sha256(data),
                 "payload_len": len(data), "prev": self._head}
        if self._encrypted:
            entry["enc"] = 1
        if retain_until is not None:
            entry["retain_until"] = retain_until
        elif ttl is not None:
            entry["retain_until"] = entry["ts"] + ttl
        self._seal(entry)
        self._by_key.setdefault(key, []).append(entry)
        return dict(entry)

    @_seal_locked
    def append(self, stream, value, ttl=None, retain_until=None,
               sync=False):
        self._require_writable()
        self._guard_check_head()
        if self._batch is not None:
            if sync:
                self.commit_batch()
            else:
                return self._stage("append", stream, value, ttl,
                                   retain_until)
        data = _as_bytes(value)
        seq = self._next_seq
        self._write_payload(seq, data)
        entry = {"seq": seq, "ts": time.time(), "kind": "append",
                 "stream": stream, "payload_hash": _sha256(data),
                 "payload_len": len(data), "prev": self._head}
        if self._encrypted:
            entry["enc"] = 1
        if retain_until is not None:
            entry["retain_until"] = retain_until
        elif ttl is not None:
            entry["retain_until"] = entry["ts"] + ttl
        self._seal(entry)
        receipt = dict(entry)
        lst = self._by_stream.setdefault(stream, [])
        entry = dict(entry)
        entry["position"] = len(lst)
        lst.append(entry)
        self._entries[seq - 1] = entry
        return receipt

    # -- group commit -----------------------------------------------------

    def begin_batch(self, max_entries=128):
        """Open a batch. Writes staged in it are NOT committed —
        their payloads are scrap and their receipts are promises —
        until commit_batch() seals them all with one fsync."""
        self._require_writable()
        if self._batch is not None:
            raise Fault("BATCH_ACTIVE", "a batch is already open")
        # v9: the batch flag flips under the seal lock, so the
        # anchoring timer's check-and-seal can never slip an
        # anchor between the flag and the first staged op
        # (whose seqs are assigned from live state at stage
        # time, and whose commit the timer defers to anyway).
        with self._seal_lock:
            self._batch = {"ops": [], "max": max_entries}
        return self

    def _stage(self, kind, name, value, ttl, retain_until):
        data = _as_bytes(value)
        seq = self._next_seq + len(self._batch["ops"])
        self._write_payload(seq, data, sync=False)
        handle = PendingEntry(kind, name)
        self._batch["ops"].append(
            {"kind": kind, "name": name, "data": data,
             "ttl": ttl, "retain_until": retain_until,
             "handle": handle, "seq": seq})
        if len(self._batch["ops"]) >= self._batch["max"]:
            # A full batch FLUSHES — it does not close. The batch
            # stays open; only commit_batch() ends it.
            self._flush_batch()
        return handle

    def _flush_batch(self):
        """Seal the currently staged ops (one append + one fsync)
        while keeping the batch open for more."""
        ops = self._batch["ops"]
        self._batch["ops"] = []
        if ops:
            self._seal_ops(ops)

    def commit_batch(self):
        """Seal every staged write with ONE append + ONE fsync and
        close the batch. The batch's entries are chained
        contiguously, carry the batch id (the first entry's seq),
        and the last carries batch_count — the end marker the scan
        rule judges by."""
        self._require_writable()
        if self._batch is None:
            raise Fault("NO_BATCH", "no batch is open")
        ops = self._batch["ops"]
        self._batch = None
        if not ops:
            return []
        return self._seal_ops(ops)

    def _seal_ops(self, ops):
        """Seal a batch's staged ops (see _seal_ops_inner).
        v9: the batch commit is a write boundary like any
        other — under the seal lock, the on-disk head is
        re-checked before the batch's lines are appended."""
        with self._seal_lock:
            self._guard_check_head()
            return self._seal_ops_inner(ops)

    def _seal_ops_inner(self, ops):
        # Durability order, the whole point: every staged payload
        # is fsynced (files, then their directory) BEFORE the chain
        # lines that name them are appended and fsynced below. A
        # crash anywhere before the chain fsync leaves only scrap;
        # a completed seal never names an undurable payload.
        if self._packed:
            # Packed: every staged record lies in the pending
            # segment — ONE file fsync (plus its directory) makes
            # the whole run durable. This is the group-commit
            # ceiling segment packing lifts: v2 paid one payload
            # fsync per write even inside a batch.
            pp = self._seg_path(PENDING_SEGMENT)
            if os.path.exists(pp):
                fd = os.open(pp, os.O_RDONLY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            _fsync_dir(self.segment_dir)
        else:
            for op in ops:
                fd = os.open(self._payload_path(op["seq"]),
                             os.O_RDONLY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            _fsync_dir(self.payload_dir)
        batch_id = ops[0]["seq"]
        entries = []
        prev = self._head
        seq = self._next_seq
        for j, op in enumerate(ops):
            entry = {"seq": seq, "ts": time.time(), "kind": op["kind"],
                     "payload_hash": _sha256(op["data"]),
                     "payload_len": len(op["data"]), "prev": prev,
                     "batch": batch_id}
            if self._encrypted:
                entry["enc"] = 1
            if op["kind"] == "put":
                entry["key"] = op["name"]
            else:
                entry["stream"] = op["name"]
            if op["retain_until"] is not None:
                entry["retain_until"] = op["retain_until"]
            elif op["ttl"] is not None:
                entry["retain_until"] = entry["ts"] + op["ttl"]
            if j == len(ops) - 1:
                entry["batch_count"] = len(ops)
            entry["hash"] = _entry_hash(entry)
            prev = entry["hash"]
            entries.append(entry)
            seq += 1
        blob = b"".join(
            json.dumps(e, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False).encode("utf-8") + b"\n"
            for e in entries)
        with open(self.chain_path, "ab") as f:
            f.write(blob)
            f.flush()
            os.fsync(f.fileno())
        sealed = []
        for op, entry in zip(ops, entries):
            self._entries.append(entry)
            self._head = entry["hash"]
            self._next_seq = entry["seq"] + 1
            if entry["kind"] == "put":
                self._by_key.setdefault(entry["key"], []).append(entry)
                sealed.append(entry)
            else:
                lst = self._by_stream.setdefault(entry["stream"], [])
                e2 = dict(entry)
                e2["position"] = len(lst)
                lst.append(e2)
                self._entries[entry["seq"] - 1] = e2
                sealed.append(e2)
            op["handle"].seq = entry["seq"]
            op["handle"].entry = dict(entry)
            op["handle"].committed = True
            # Count toward anchor/checkpoint dues but do NOT emit
            # here: an anchor or checkpoint sealed mid-batch would
            # interrupt the batch's contiguous run and the scan rule
            # would (rightly) call the batch unterminated. Emissions
            # happen once, after the whole batch is in.
            if entry["kind"] != "anchor":
                self._since_anchor += 1
                self._since_anchor_bytes += \
                    entry.get("payload_len", 0) or 0
            if entry["kind"] != "checkpoint":
                self._since_checkpoint += 1
            # v10: spill records land in chain order here;
            # minting is deferred to the cadence check below.
            self._vfc_note_seal(entry, mint=False)
        # v10: one cadence check for the whole batch, over the
        # final head, with the spill complete through it —
        # placed BEFORE the anchor block so a due mint rides
        # under the batch's own anchor, exactly as a single
        # seal's mint does, instead of landing beyond it.
        if self._vfc_active():
            self._vfc_cadence_check()
        if self.auto_checkpoint \
                and self._since_checkpoint >= self.auto_checkpoint:
            self.checkpoint()
        if self.signer is not None and self._anchor_due():
            self._seal_anchor()
        self._seg_maybe_roll()
        return [dict(e) for e in sealed]

    def rollback_batch(self):
        """Abandon the open batch. Its payloads were never sealed;
        they are removed here by the owner's hand (a crash instead
        would leave them as named orphan scrap)."""
        if self._batch is None:
            raise Fault("NO_BATCH", "no batch is open")
        ops = self._batch["ops"]
        self._batch = None
        pend = {op["seq"] for op in ops
                if self._seg_map.get(op["seq"], (None,))[0]
                == PENDING_SEGMENT}
        for op in ops:
            if op["seq"] in pend:
                continue
            p = self._payload_path(op["seq"])
            if os.path.exists(p):
                os.unlink(p)
        if pend:
            self._seg_rewrite_pending(drop=pend)
        if ops:
            _fsync_dir(self.payload_dir)
        return len(ops)

    def batch(self, max_entries=128):
        return _BatchContext(self, max_entries)

    @_seal_locked
    def expire(self, seq=None, key=None):
        """Provable deletion. Order is the proof: the expiry receipt
        seals into the chain FIRST; only then does the payload leave
        the disk. A crash between the two leaves a committed expiry
        with its scrub pending — named by verify, completed by the
        next writable open, never a silent state."""
        self._require_writable()
        self._require_no_batch("expire")
        if (seq is None) == (key is None):
            raise Fault("BAD_EXPIRY", "expire takes exactly one of seq=/key=")
        if key is not None:
            versions = self._by_key.get(key)
            if not versions:
                raise Fault("NO_SUCH_KEY", "no record under key %r" % key)
            target = versions[-1]
            seq = target["seq"]
        else:
            if seq < 1 or seq > len(self._entries):
                raise Fault("NO_SUCH_ENTRY", "no entry %d" % seq)
            target = self._entries[seq - 1]
            if target["kind"] not in ("put", "append"):
                raise Fault("NOT_A_PAYLOAD",
                            "entry %d holds no payload" % seq)
        if seq in self._expired_map():
            raise Fault("ALREADY_EXPIRED", "entry %d already expired" % seq)
        entry = {"seq": self._next_seq, "ts": time.time(),
                 "kind": "expire", "target_seq": seq,
                 "target_hash": target["payload_hash"],
                 "prev": self._head}
        self._seal(entry)
        self._expired[seq] = entry
        self._cache_evict(seq)
        self._dc_tombstone(target["payload_hash"])
        self._remove_payload_bytes(seq)
        if target.get("enc"):
            # Cryptographic shredding: the record key dies with
            # the payload. Any ciphertext copy that lingers
            # anywhere — a backup, a snapshot, a stolen image —
            # is noise from this moment; the key exists nowhere.
            self._shred_record_key(seq)
        return dict(entry)

    def sweep(self, now=None):
        """Seal expiries for every payload whose retention has run
        out, then scrub. Returns the expiry receipts sealed."""
        self._require_writable()
        self._require_no_batch("sweep")
        now = time.time() if now is None else now
        sealed = []
        expired = self._expired_map()
        for e in list(self._entries):
            if e["kind"] in ("put", "append") \
                    and e.get("retain_until") is not None \
                    and e["retain_until"] <= now \
                    and e["seq"] not in expired:
                sealed.append(self.expire(seq=e["seq"]))
        return sealed

    # -- sealed secondary indexes (v3) --------------------------------
    # An index here is not a side file the store happens to keep:
    # it is a chain entry. build_index() computes the mapping from
    # the committed entries, writes the index file, and seals an
    # `index` entry carrying the file's hash and the chain position
    # it covers. verify() recomputes the mapping from the real
    # entries and compares — a forged index file fails its sealed
    # hash, and a forged hash fails the recompute, the checkpoint
    # discipline applied to lookups. lookup() trusts an index only
    # as far as its sealed hash checks out, and says where its
    # answer came from.

    def _index_path(self, field):
        return os.path.join(self.path, INDEX_DIR, field + ".json")

    @staticmethod
    def _index_content(entries, field, covers_seq):
        mapping = {}
        for e in entries:
            if e["seq"] > covers_seq:
                break
            if field == "key" and e["kind"] == "put":
                mapping.setdefault(e["key"], []).append(e["seq"])
            elif field == "stream" and e["kind"] == "append":
                mapping.setdefault(e["stream"], []).append(e["seq"])
        body = {"field": field, "covers_seq": covers_seq,
                "map": mapping}
        return json.dumps(body, sort_keys=True,
                          separators=(",", ":"),
                          ensure_ascii=False).encode("utf-8"), mapping

    @_seal_locked
    def build_index(self, field):
        """Compute the name → seqs mapping for field ("key" or
        "stream") over the committed chain, write the index file,
        and seal an entry attesting it. Returns the sealed entry."""
        self._require_writable()
        self._require_no_batch("build_index")
        if field not in ("key", "stream"):
            raise Fault("BAD_INDEX_FIELD",
                        "indexes are built over 'key' or 'stream', "
                        "got %r" % field)
        if not self._entries:
            raise Fault("NOTHING_TO_INDEX", "the chain is empty")
        covers_seq = self._entries[-1]["seq"]
        content, mapping = self._index_content(self._entries, field,
                                                covers_seq)
        os.makedirs(os.path.join(self.path, INDEX_DIR),
                    exist_ok=True)
        tmp = os.path.join(self.path, INDEX_DIR,
                           ".tmp-%s-%d" % (field, os.getpid()))
        with open(tmp, "wb") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.rename(tmp, self._index_path(field))
        _fsync_dir(os.path.join(self.path, INDEX_DIR))
        entry = {"seq": self._next_seq, "ts": time.time(),
                 "kind": "index", "field": field,
                 "covers_seq": covers_seq,
                 "index_hash": _sha256(content),
                 "names": len(mapping),
                 "refs": sum(len(v) for v in mapping.values()),
                 "prev": self._head}
        self._seal(entry)
        return dict(entry)

    def lookup(self, field, name):
        """Answer name → [seqs] for field, using the latest sealed
        index whose file still matches its sealed hash, extended
        by a scan of the tail the index does not cover. An index
        file that fails its hash is rejected — named in the result
        — and the answer falls back to a full scan. The result
        always says where it came from."""
        if field not in ("key", "stream"):
            raise Fault("BAD_INDEX_FIELD",
                        "indexes are built over 'key' or 'stream', "
                        "got %r" % field)
        kind = "put" if field == "key" else "append"
        name_field = "key" if field == "key" else "stream"

        def scan(upto=None, after=0):
            return [e["seq"] for e in self._entries
                    if e["kind"] == kind
                    and e.get(name_field) == name
                    and e["seq"] > after
                    and (upto is None or e["seq"] <= upto)]

        idx_entry = None
        for e in reversed(self._entries):
            if e["kind"] == "index" and e["field"] == field:
                idx_entry = e
                break
        if idx_entry is None:
            return {"field": field, "name": name, "seqs": scan(),
                    "source": "scan", "index_seq": None,
                    "index_rejected": None}
        rejected = None
        mapping = None
        p = self._index_path(field)
        if not os.path.exists(p):
            rejected = "INDEX_FILE_MISSING"
        else:
            with open(p, "rb") as f:
                raw = f.read()
            if _sha256(raw) != idx_entry["index_hash"]:
                rejected = "INDEX_FILE_MISMATCH"
            else:
                try:
                    mapping = json.loads(
                        raw.decode("utf-8"))["map"]
                except Exception:
                    rejected = "INDEX_FILE_MISMATCH"
        if rejected is not None:
            return {"field": field, "name": name, "seqs": scan(),
                    "source": "scan", "index_seq": idx_entry["seq"],
                    "index_rejected": rejected}
        seqs = list(mapping.get(name, []))
        covers = idx_entry["covers_seq"]
        tail = scan(after=covers)
        return {"field": field, "name": name, "seqs": seqs + tail,
                "source": "index" if not tail else "index+tail",
                "index_seq": idx_entry["seq"],
                "index_rejected": None}

    # -- store-level compaction (v3) ----------------------------------
    # Stone #33 at store scale. The chain itself is NEVER rewritten
    # — it is the testimony, and it stays walkable forever. What
    # leaves is payload bytes: versions superseded before the
    # horizon, and payloads already expired. The horizon must be
    # ATTESTED before anything moves (a signed anchor covering it,
    # or a sealed checkpoint), and the compact entry seals the
    # witnessed summary — every departing seq with the hash that
    # left — BEFORE the first payload is unlinked. The order is
    # the proof, exactly as with expiry. Afterwards a time-travel
    # read into the range answers "compacted", receipts attached:
    # the past is still provable, it is just no longer retrievable,
    # and now there are two distinct words for the two ways that
    # happens (expired = deleted on purpose; compacted = aged out
    # under a witnessed summary).

    @_seal_locked
    def compact(self, before_seq):
        self._require_writable()
        self._require_no_batch("compact")
        if not self._entries or before_seq < 2 \
                or before_seq > self._entries[-1]["seq"]:
            raise Fault("BAD_HORIZON",
                        "compact(before_seq) needs 2 <= before_seq "
                        "<= head (%d)"
                        % (self._entries[-1]["seq"]
                           if self._entries else 0))
        attested = any(
            (e["kind"] == "anchor" or e["kind"] == "checkpoint")
            and e["covers_seq"] >= before_seq - 1
            for e in self._entries)
        if not attested:
            raise Fault(
                "COMPACT_UNATTESTED",
                "no anchor or checkpoint attests the chain up to "
                "entry %d; seal one first — compaction moves only "
                "under a witness" % (before_seq - 1))
        verdict = self.verify()
        if not verdict["valid"]:
            raise Fault(
                "COMPACT_REFUSED",
                "the store does not verify; compaction never runs "
                "on a chain in doubt (first error: %s)"
                % (verdict["errors"][0]["code"]
                   if verdict["errors"] else "unknown"))
        expired = self._expired_map()
        compacted = self._compacted_map()
        latest_put = {}
        for e in self._entries:
            if e["kind"] == "put":
                latest_put[e["key"]] = e["seq"]
        removed = []
        for e in self._entries:
            if e["seq"] >= before_seq:
                break
            if e["kind"] not in ("put", "append"):
                continue
            if e["seq"] in compacted:
                continue
            if e["seq"] in expired:
                gone = not self._payload_exists(e["seq"])
                if not gone:
                    removed.append({"seq": e["seq"],
                                    "payload_hash":
                                        e["payload_hash"]})
                continue
            if e["kind"] == "put" \
                    and latest_put.get(e["key"], e["seq"]) > e["seq"]:
                removed.append({"seq": e["seq"],
                                "payload_hash": e["payload_hash"]})
        entry = {"seq": self._next_seq, "ts": time.time(),
                 "kind": "compact", "horizon": before_seq,
                 "removed": removed,
                 "removed_count": len(removed),
                 "prev": self._head}
        self._seal(entry)
        self._compacted = self._compacted_map()
        by_seq = {e["seq"]: e for e in self._entries}
        for r in removed:
            self._cache_evict(r["seq"])
            self._dc_tombstone(r["payload_hash"])
            self._remove_payload_bytes(r["seq"])
            if by_seq[r["seq"]].get("enc"):
                # The ciphertext is gone; its key goes too, so a
                # ciphertext copy resurfacing later opens nothing.
                self._shred_record_key(r["seq"])
        return dict(entry)

    def _compacted_map(self):
        out = {}
        for e in self._entries:
            if e["kind"] == "compact":
                for r in e["removed"]:
                    out[r["seq"]] = e
        return out

    # -- reads --------------------------------------------------------------

    def _version_result(self, entry):
        """A read result for one put entry: the value if it is still
        held, its status, and the receipts that prove either way."""
        exp = self._expired.get(entry["seq"])
        if exp is not None:
            return {"status": "expired", "value": None,
                    "entry": dict(entry), "expiry": dict(exp)}
        comp = self._compacted.get(entry["seq"])
        if comp is not None:
            return {"status": "compacted", "value": None,
                    "entry": dict(entry), "expiry": None,
                    "compaction": dict(comp)}
        data = self._read_payload(entry)
        if data is None:
            return {"status": "payload_missing", "value": None,
                    "entry": dict(entry), "expiry": None}
        if _sha256(data) != entry["payload_hash"]:
            return {"status": "payload_tampered", "value": None,
                    "entry": dict(entry), "expiry": None}
        return {"status": "ok", "value": data, "entry": dict(entry),
                "expiry": None}

    def get(self, key):
        versions = self._by_key.get(key)
        if not versions:
            return {"status": "missing", "value": None, "entry": None,
                    "expiry": None}
        return self._version_result(versions[-1])

    def get_as_of(self, key, seq=None, ts=None):
        """The value the store held for key at a chain position or a
        timestamp, with the receipts. If that version has since been
        expired, the value is gone — provably — and the result says
        so, receipts attached; the past is provable even when it is
        no longer retrievable."""
        if (seq is None) == (ts is None):
            raise Fault("BAD_AS_OF",
                        "get_as_of takes exactly one of seq=/ts=")
        versions = self._by_key.get(key)
        if not versions:
            return {"status": "missing", "value": None, "entry": None,
                    "expiry": None}
        chosen = None
        for e in versions:
            if (seq is not None and e["seq"] <= seq) or \
                    (ts is not None and e["ts"] <= ts):
                chosen = e
            else:
                break
        if chosen is None:
            return {"status": "missing", "value": None, "entry": None,
                    "expiry": None}
        return self._version_result(chosen)

    def history(self, key):
        out = []
        versions = self._by_key.get(key, [])
        for i, e in enumerate(versions):
            r = self._version_result(e)
            r["current"] = (i == len(versions) - 1)
            out.append(r)
        return out

    def read_stream(self, stream, start=0, count=None):
        items = self._by_stream.get(stream, [])
        sliced = items[start:] if count is None \
            else items[start:start + count]
        out = []
        for e in sliced:
            exp = self._expired.get(e["seq"])
            if exp is not None:
                out.append({"position": e["position"],
                            "status": "expired", "value": None,
                            "entry": dict(e), "expiry": dict(exp)})
                continue
            if e["seq"] in self._compacted:
                out.append({"position": e["position"],
                            "status": "compacted", "value": None,
                            "entry": dict(e), "expiry": None})
                continue
            data = self._read_payload(e)
            if data is None:
                status = "payload_missing"
            elif _sha256(data) != e["payload_hash"]:
                status = "payload_tampered"
            else:
                status = "ok"
            out.append({"position": e["position"], "status": status,
                        "value": data if status == "ok" else None,
                        "entry": dict(e), "expiry": None})
        return out

    # -- the query layer (v4) ---------------------------------------
    # ask() runs a question over the chain. Two executions of the
    # same question may differ only in their PLAN — where the
    # candidate names came from — never in the answer: the sealed
    # index, when used, enumerates names and seqs, and every
    # judgement after that (horizon, status, predicates) is made
    # from the chain entries themselves, exactly as the scan path
    # makes it. Plan-independence is a proof gate (gate (u)), not
    # a hope.

    def _index_map_for(self, entries, field):
        """The latest sealed index for field within `entries`,
        validated the way lookup() validates it: the file must
        hash-match its sealing entry. Returns (mapping,
        index_entry, rejected_code); mapping is None when the
        index cannot be used, with the reason named."""
        idx_entry = None
        for e in reversed(entries):
            if e["kind"] == "index" and e["field"] == field:
                idx_entry = e
                break
        if idx_entry is None:
            return None, None, None
        p = self._index_path(field)
        if not os.path.exists(p):
            return None, idx_entry, "INDEX_FILE_MISSING"
        with open(p, "rb") as f:
            raw = f.read()
        if _sha256(raw) != idx_entry["index_hash"]:
            return None, idx_entry, "INDEX_FILE_MISMATCH"
        try:
            mapping = json.loads(raw.decode("utf-8"))["map"]
        except Exception:
            return None, idx_entry, "INDEX_FILE_MISMATCH"
        return mapping, idx_entry, None

    def _execute_query(self, nq, plan="auto", bound_seq=None):
        """Run a normalized query. bound_seq restricts the WORLD
        to a chain prefix — the attestation judge's view: the
        question is re-asked against exactly the chain the
        attestation saw, while value retrievability is judged
        against today's disk and today's departure receipts."""
        entries = self._entries if bound_seq is None \
            else self._entries[:bound_seq]
        by_key, by_stream, exp_w, comp_w = _world_from(entries)
        family = "keys" if nq["streams"] is None else "stream"
        field = "key" if family == "keys" else "stream"
        world = by_key if family == "keys" else by_stream
        world_head_seq = entries[-1]["seq"] if entries else 0

        def in_horizon(e):
            if nq["as_of_seq"] is not None:
                return e["seq"] <= nq["as_of_seq"]
            if nq["as_of_ts"] is not None:
                return e["ts"] <= nq["as_of_ts"]
            return True

        def in_window(e):
            lo, hi = nq["seq"]
            if lo is not None and e["seq"] < lo:
                return False
            if hi is not None and e["seq"] > hi:
                return False
            lo, hi = nq["ts"]
            if lo is not None and e["ts"] < lo:
                return False
            if hi is not None and e["ts"] > hi:
                return False
            return True

        # ---- candidate enumeration: the ONLY place a plan exists
        plan_used = "scan"
        index_seq = None
        index_rejected = None
        seqs_by_name = None
        index_covers = None
        if plan in ("auto", "index"):
            mapping, idx_entry, rejected = self._index_map_for(
                entries, field)
            if mapping is not None:
                index_covers = idx_entry["covers_seq"]
                seqs_by_name = {}
                names = set(mapping) | set(world)
                for name in names:
                    seqs = list(mapping.get(name, []))
                    known = set(seqs)
                    for e in world.get(name, []):
                        if e["seq"] > index_covers \
                                and e["seq"] not in known:
                            seqs.append(e["seq"])
                    seqs_by_name[name] = sorted(seqs)
                index_seq = idx_entry["seq"]
            elif idx_entry is not None:
                index_rejected = rejected
                if plan == "index":
                    raise Fault(
                        rejected,
                        "the query asked for plan 'index' but the "
                        "sealed %s index at entry %d cannot be "
                        "used: %s" % (field, idx_entry["seq"],
                                      rejected))
            elif plan == "index":
                raise Fault(
                    "NO_INDEX",
                    "the query asked for plan 'index' but this "
                    "store has no sealed index over %r; build one "
                    "with build_index(%r) first" % (field, field))

        if family == "keys":
            if nq["keys"] is not None:
                names = list(nq["keys"])
            elif nq["key_prefix"] is not None:
                pool = seqs_by_name if seqs_by_name is not None \
                    else world
                names = sorted(k for k in pool
                               if k.startswith(nq["key_prefix"]))
            else:
                pool = seqs_by_name if seqs_by_name is not None \
                    else world
                names = sorted(pool)
        else:
            names = list(nq["streams"])
        by_seq = {}
        for lst in world.values():
            for e in lst:
                by_seq[e["seq"]] = e

        def versions_of(name):
            if seqs_by_name is not None:
                out = []
                for s in seqs_by_name.get(name, []):
                    e = by_seq.get(s)
                    if e is not None:
                        out.append(e)
                return out
            return list(world.get(name, []))

        candidates = []
        for name in names:
            vs = [e for e in versions_of(name)
                  if in_horizon(e) and in_window(e)]
            if family == "keys" and nq["versions"] == "current":
                if vs:
                    candidates.append(vs[-1])
            else:
                candidates.extend(vs)
        candidates.sort(key=lambda e: e["seq"])
        if seqs_by_name is not None:
            # The plan names itself the way lookup() does: the
            # index answered alone, or the index plus the tail it
            # does not cover — judged by whether any CANDIDATE
            # came from beyond the index's coverage.
            tail_used = any(e["seq"] > index_covers
                            for e in candidates)
            plan_used = "index+tail" if tail_used else "index"

        def status_at(e):
            x = exp_w.get(e["seq"])
            if x is not None and in_horizon(x):
                return "expired"
            c = comp_w.get(e["seq"])
            if c is not None and in_horizon(c):
                return "compacted"
            return "live"

        # ---- the value phase: status at the horizon from chain
        # facts; values from today's disk, departures named.
        blind = self._encrypted and self._master_key is None
        agg = nq["aggregate"]
        needs_value = bool(nq["where"]) or nq["values"] \
            or (agg is not None and agg["op"] != "count") \
            or nq.get("group_by") is not None \
            or nq.get("join") is not None
        if blind and needs_value:
            raise Fault(
                "QUERY_ENCRYPTED_BLIND",
                "this query asks for payload contents (values, "
                "field predicates, a field aggregate, a grouping "
                "or a join) but the store at %s is encrypted and "
                "its master key is not in the environment (%s); "
                "a blind query may use scope, windows, as-of "
                "and count only, with values off — it is refused "
                "by name rather than answered empty"
                % (self.path, self._key_env))
        records = []
        unretrievable = []
        n_expired = n_compacted = opaque = non_numeric = 0
        parsed = {}
        datas = {}      # seq -> payload bytes read this run, kept
                        # for the aggregate phase when the result
                        # itself does not carry values

        def payload_json(e, data):
            if e["seq"] not in parsed:
                try:
                    obj = json.loads(data.decode("utf-8"))
                except Exception:
                    obj = None
                parsed[e["seq"]] = obj if isinstance(obj, dict) \
                    else False
            return parsed[e["seq"]]

        for e in candidates:
            st = status_at(e)
            if st == "expired":
                n_expired += 1
                continue
            if st == "compacted":
                n_compacted += 1
                continue
            data = None
            if needs_value:
                if e["seq"] in self._expired:
                    unretrievable.append(
                        {"seq": e["seq"], "status": "expired"})
                    continue
                if e["seq"] in self._compacted:
                    unretrievable.append(
                        {"seq": e["seq"], "status": "compacted"})
                    continue
                try:
                    data = self._read_payload(e)
                except Fault as fe:
                    unretrievable.append(
                        {"seq": e["seq"], "status": fe.code.lower()})
                    continue
                if data is None:
                    unretrievable.append(
                        {"seq": e["seq"],
                         "status": "payload_missing"})
                    continue
                if _sha256(data) != e["payload_hash"]:
                    unretrievable.append(
                        {"seq": e["seq"],
                         "status": "payload_tampered"})
                    continue
                datas[e["seq"]] = data
            elif blind and not os.path.exists(
                    self._payload_path(e["seq"])):
                # Blind mode reads no contents, but a payload that
                # is simply gone is a chain-visible fact (its file
                # is absent and no receipt attests a leaving), and
                # the count must not pretend otherwise.
                unretrievable.append(
                    {"seq": e["seq"], "status": "payload_missing"})
                continue
            if nq["where"]:
                obj = payload_json(e, data)
                if obj is False:
                    opaque += 1
                    continue
                if not all(_pred_holds(obj, p) for p in nq["where"]):
                    continue
            rec = {"seq": e["seq"], "kind": e["kind"],
                   "ts": e["ts"], "status": "ok",
                   "value": data if nq["values"] else None,
                   "entry": dict(e)}
            if family == "keys":
                rec["key"] = e["key"]
            else:
                rec["stream"] = e["stream"]
                rec["position"] = e["position"]
            records.append(rec)

        agg_out = None
        if agg is not None and nq.get("group_by") is None:
            if agg["op"] == "count":
                agg_out = {"op": "count", "field": None,
                           "value": len(records),
                           "contributing": len(records)}
            else:
                vals = []
                for rec in records:
                    e = by_seq[rec["seq"]]
                    if rec["seq"] in parsed:
                        obj = parsed[rec["seq"]]
                    else:
                        obj = payload_json(e, datas[rec["seq"]])
                    if obj is False:
                        opaque += 1
                        continue
                    fv = obj.get(agg["field"])
                    if _is_num(fv):
                        vals.append(fv)
                    else:
                        non_numeric += 1
                if not vals:
                    value = None
                elif agg["op"] == "sum":
                    value = sum(vals)
                elif agg["op"] == "min":
                    value = min(vals)
                else:
                    value = max(vals)
                agg_out = {"op": agg["op"], "field": agg["field"],
                           "value": value,
                           "contributing": len(vals)}

        # ---- v7: grouped aggregation. Groups form over the
        # matched records' parsed payloads; the whole-set
        # aggregate above is skipped (agg_out stays None) —
        # the groups ARE the aggregate. Every record a group
        # could not take is counted by name in the meta:
        # missing field, non-scalar key, opaque payload.
        groups_out = None
        n_group_missing = n_non_groupable = 0
        if nq.get("group_by") is not None:
            gf = nq["group_by"]
            buckets = {}
            for rec in records:
                e = by_seq[rec["seq"]]
                obj = payload_json(e, datas[rec["seq"]])
                if obj is False:
                    opaque += 1
                    continue
                if gf not in obj:
                    n_group_missing += 1
                    continue
                kv = obj[gf]
                if isinstance(kv, (dict, list)):
                    n_non_groupable += 1
                    continue
                b = buckets.setdefault(
                    _scalar_bucket(kv),
                    {"key": kv, "matched": 0, "vals": []})
                b["matched"] += 1
                if agg is not None and agg["op"] != "count":
                    fv = obj.get(agg["field"])
                    if _is_num(fv):
                        b["vals"].append(fv)
                    else:
                        non_numeric += 1
            groups_out = []
            for b in sorted(buckets.values(),
                            key=lambda b: _group_sort_key(b["key"])):
                if agg["op"] == "count":
                    gagg = {"op": "count", "field": None,
                            "value": b["matched"],
                            "contributing": b["matched"]}
                else:
                    vals = b["vals"]
                    if not vals:
                        gval = None
                    elif agg["op"] == "sum":
                        gval = sum(vals)
                    elif agg["op"] == "min":
                        gval = min(vals)
                    else:
                        gval = max(vals)
                    gagg = {"op": agg["op"], "field": agg["field"],
                            "value": gval,
                            "contributing": len(vals)}
                groups_out.append({"key": b["key"],
                                   "matched": b["matched"],
                                   "aggregate": gagg})

        # ---- v7: the join. The right side runs as a full
        # sub-ask under the standing machinery (its own where,
        # windows, versions and as-of), then pairs by equality
        # of the named fields. Both sides' honesty counts merge
        # into the one meta — chain seqs are unique, so the
        # merged unretrievable list stays exact.
        join_out = None
        out_records = records
        out_matched = len(records)
        if nq.get("join") is not None:
            js = nq["join"]
            lf, rf = js["on"]
            right_nq = dict(js["side"])
            right_nq["values"] = True
            rres = self._execute_query(right_nq, plan="scan",
                                       bound_seq=bound_seq)

            def side_obj(data):
                try:
                    obj = json.loads(data.decode("utf-8"))
                except Exception:
                    return False
                return obj if isinstance(obj, dict) else False

            rindex = {}
            r_field_missing = 0
            for r in rres["records"]:
                obj = side_obj(r["value"])
                if obj is False or rf not in obj \
                        or isinstance(obj.get(rf), (dict, list)):
                    r_field_missing += 1
                    continue
                rindex.setdefault(_scalar_bucket(obj[rf]),
                                  []).append(r)

            def pair_side(rec, strip):
                if not strip:
                    return rec
                out = dict(rec)
                out["value"] = None
                return out

            pairs = []
            paired_right = set()
            l_field_missing = 0
            unmatched_left = 0
            for rec in records:
                obj = payload_json(by_seq[rec["seq"]],
                                   datas[rec["seq"]])
                if obj is False or lf not in obj \
                        or isinstance(obj.get(lf), (dict, list)):
                    l_field_missing += 1
                    matches = []
                else:
                    matches = rindex.get(_scalar_bucket(obj[lf]),
                                         [])
                if matches:
                    for m in matches:
                        paired_right.add(m["seq"])
                        pairs.append(
                            {"left": pair_side(rec, False),
                             "right": pair_side(
                                 m, not nq["values"])})
                else:
                    unmatched_left += 1
                    if js["kind"] == "left":
                        pairs.append(
                            {"left": pair_side(rec, False),
                             "right": None})
            indexed_right = sum(len(v) for v in rindex.values())
            rmeta = rres["meta"]
            seen_unret = {u["seq"] for u in unretrievable}
            for u in rmeta["unretrievable"]:
                if u["seq"] not in seen_unret:
                    unretrievable.append(u)
                    seen_unret.add(u["seq"])
            n_expired += rmeta["expired_at_asof"]
            n_compacted += rmeta["compacted_at_asof"]
            opaque += rmeta["opaque"]
            non_numeric += rmeta["non_numeric"]

            def horizon_seq(side_nq):
                if side_nq.get("as_of_seq") is not None:
                    return min(side_nq["as_of_seq"],
                               world_head_seq)
                if side_nq.get("as_of_ts") is not None:
                    h = 0
                    for e in entries:
                        if e["ts"] <= side_nq["as_of_ts"]:
                            h = e["seq"]
                    return h
                return world_head_seq

            join_out = {
                "kind": js["kind"], "on": [lf, rf],
                "left": {"head_seq": horizon_seq(nq),
                         "matched": len(records),
                         "candidates": len(candidates)},
                "right": {"head_seq": horizon_seq(js["side"]),
                          "matched": len(rres["records"]),
                          "candidates": rmeta["candidates"]},
                "unmatched_left": unmatched_left,
                "unmatched_right": indexed_right - len(paired_right),
                "left_field_missing": l_field_missing,
                "right_field_missing": r_field_missing,
                "plan": "scan pairing over both sides' "
                        "enumeration"}
            out_records = pairs
            out_matched = len(pairs)

        return {"query": nq, "plan": plan_used,
                "index_seq": index_seq,
                "index_rejected": index_rejected,
                "head": entries[-1]["hash"] if entries else GENESIS,
                "head_seq": world_head_seq,
                "records": out_records, "aggregate": agg_out,
                "groups": groups_out, "join": join_out,
                "matched": out_matched,
                "meta": {"candidates": len(candidates),
                         "expired_at_asof": n_expired,
                         "compacted_at_asof": n_compacted,
                         "unretrievable": unretrievable,
                         "opaque": opaque,
                         "non_numeric": non_numeric,
                         "group_field_missing": n_group_missing,
                         "non_groupable": n_non_groupable,
                         "encrypted": self._encrypted,
                         "key_present": self._master_key is not None,
                         "blind": blind}}

    @_seal_locked
    def ask(self, query, plan="auto", seal=False):
        """Ask the store a question (see the query grammar above
        _normalize_query). plan is "auto" (use a sealed index when
        one serves), "scan", or "index" (refused by name when no
        usable index exists). With seal=True the answer is also
        sealed into the chain as a `query` entry — an attestation
        a later verify_query_receipt() can re-judge by recompute,
        against the very head the answer described."""
        if plan not in ("auto", "scan", "index"):
            raise Fault("BAD_QUERY",
                        "plan is 'auto', 'scan' or 'index', got %r"
                        % (plan,))
        nq = _normalize_query(query)
        if seal:
            self._require_writable()
            self._require_no_batch("a sealed query")
        res = self._execute_query(nq, plan=plan)
        if seal:
            refs = _refs_of(res)
            entry = {"seq": self._next_seq, "ts": time.time(),
                     "kind": "query", "query": nq,
                     "head_seq": res["head_seq"],
                     "head": res["head"], "plan": res["plan"],
                     "matched": res["matched"], "refs": refs,
                     "aggregate": res["aggregate"],
                     "groups": res["groups"],
                     "join": res["join"],
                     "commitment": _query_commitment(
                         nq, refs, res["aggregate"],
                         groups=res["groups"], join=res["join"]),
                     "prev": self._head}
            self._seal(entry)
            res["receipt"] = dict(entry)
        return res

    @_seal_locked
    def ask_sql(self, sql, plan="auto", seal=False):
        """Ask the store a question in SQL (DESIGN v8 — the
        SQL front door). The statement is translated to a
        canonical ask by the pure translator (_sql_translate)
        BEFORE the store is consulted: anything outside the
        declared subset faults there, by name, and nothing
        executes. The answer is the canonical ask's answer,
        shaped by the statement's presentation (field list,
        ORDER BY, LIMIT — presentation only, never sealed),
        plus `sql` (the text as submitted), `canonical_query`
        (the normalized ask it translated to) and
        `presentation`. With seal=True the sealed entry is a
        `query` entry exactly as ask() seals one, plus the
        original SQL text attested under `sql` and covered by
        the commitment — verify_query_receipt() re-judges it
        by the standing recompute."""
        if plan not in ("auto", "scan", "index"):
            raise Fault("BAD_QUERY",
                        "plan is 'auto', 'scan' or 'index', "
                        "got %r" % (plan,))
        nq, pres = _sql_translate(sql)
        if seal:
            self._require_writable()
            self._require_no_batch("a sealed query")
        res = self._execute_query(nq, plan=plan)
        out = _sql_present(res, pres)
        out["sql"] = sql
        out["canonical_query"] = res["query"]
        if seal:
            refs = _refs_of(res)
            entry = {"seq": self._next_seq, "ts": time.time(),
                     "kind": "query", "query": nq,
                     "head_seq": res["head_seq"],
                     "head": res["head"], "plan": res["plan"],
                     "matched": res["matched"], "refs": refs,
                     "aggregate": res["aggregate"],
                     "groups": res["groups"],
                     "join": res["join"],
                     "sql": sql,
                     "commitment": _query_commitment(
                         nq, refs, res["aggregate"],
                         groups=res["groups"], join=res["join"],
                         sql=sql),
                     "prev": self._head}
            self._seal(entry)
            out["receipt"] = dict(entry)
        return out

    @staticmethod
    def translate_sql(sql):
        """The pure SQL translation (DESIGN v8), as a Store
        class surface beside the module function of the same
        name: (canonical ask, presentation) for one statement,
        faulting by name on anything outside the subset."""
        return _sql_translate(sql)

    def _judge_attestation(self, e, prefix):
        """Re-judge a sealed query receipt or view by recompute.
        Three verdicts, kept distinct because they mean different
        things: VALID (the recompute reproduces the attestation
        exactly), MISMATCH (the recompute disagrees — forgery, or
        a context that is not the one attested), and UNVERIFIABLE
        (evidence the attestation judged has since departed under
        a lawful receipt — deletion is a right here, so the
        attestation is not false, it is unjudgeable now, and the
        departed seqs are named). Departed evidence means the
        attested results AND any candidate the recompute finds
        unretrievable beyond them: an answer's exclusions rest
        on the candidates it judged and turned away, so when one
        of those has departed, the answer's completeness cannot
        be re-established either — the same UNVERIFIABLE, naming
        those seqs in `departed` beside any attested ones."""
        if e["kind"] == "query":
            hseq, hhash = e["head_seq"], e["head"]
        else:
            hseq, hhash = e["derived_from_seq"], \
                e["derived_from_head"]
        out = {"seq": e["seq"], "kind": e["kind"],
               "head_seq": hseq, "head": hhash,
               "current_head_seq": len(self._entries),
               "current_head": self._head,
               "valid": False, "verifiable": False, "code": None,
               "departed": [], "matched": e["matched"]}
        if hseq > len(self._entries):
            out["code"] = prefix + "_HEAD_GONE"
            out["message"] = (
                "the attestation at %d names head %d, but the "
                "chain holds %d entries — the head it ran against "
                "is not here to judge against"
                % (e["seq"], hseq, len(self._entries)))
            return out
        actual = self._entries[hseq - 1]["hash"] if hseq >= 1 \
            else GENESIS
        if actual != hhash:
            out["code"] = prefix + "_HEAD_MISMATCH"
            out["verifiable"] = True
            out["message"] = (
                "the attestation at %d names head %s at %d; entry "
                "%d holds %s" % (e["seq"], hhash, hseq, hseq,
                                 actual))
            return out
        res = self._execute_query(e["query"], plan="scan",
                                  bound_seq=hseq)
        recomputed = _refs_of(res)
        unret = {u["seq"]: u["status"]
                 for u in res["meta"]["unretrievable"]}
        attested_seqs = []
        for r in e["refs"]:
            attested_seqs.append(r[0])
            if len(r) > 2 and r[2] is not None:
                attested_seqs.append(r[2])
        departed = [{"seq": s, "status": unret[s]}
                    for s in attested_seqs if s in unret]
        attested_set = set(attested_seqs)
        departed_candidates = [
            {"seq": s, "status": unret[s]}
            for s in sorted(unret) if s not in attested_set]
        if departed or departed_candidates:
            out["code"] = prefix + "_UNVERIFIABLE"
            out["departed"] = departed + departed_candidates
            if departed and departed_candidates:
                out["message"] = (
                    "the attestation at %d judged evidence that "
                    "has since departed under lawful receipts "
                    "(seqs %s); candidates it judged and "
                    "excluded have also since departed (seqs "
                    "%s), so the completeness of its answer "
                    "cannot be re-established either; it cannot "
                    "be re-judged, and is not judged false"
                    % (e["seq"],
                       [d["seq"] for d in departed],
                       [d["seq"] for d in departed_candidates]))
            elif departed_candidates:
                out["message"] = (
                    "the attestation at %d judged and excluded "
                    "candidates that have since departed under "
                    "lawful receipts (seqs %s); whether they "
                    "would have matched cannot be "
                    "re-established, so the completeness of "
                    "its answer is unjudgeable now; it cannot "
                    "be re-judged, and is not judged false"
                    % (e["seq"],
                       [d["seq"] for d in departed_candidates]))
            else:
                out["message"] = (
                    "the attestation at %d judged evidence that "
                    "has since departed under lawful receipts "
                    "(seqs %s); it cannot be re-judged, and is "
                    "not judged false"
                    % (e["seq"], [d["seq"] for d in departed]))
            return out
        if recomputed != [list(r) for r in e["refs"]] \
                or res["aggregate"] != e["aggregate"] \
                or res["groups"] != e.get("groups") \
                or res["join"] != e.get("join") \
                or _query_commitment(e["query"],
                                     [list(r) for r in e["refs"]],
                                     e["aggregate"],
                                     groups=e.get("groups"),
                                     join=e.get("join"),
                                     sql=e.get("sql")) \
                != e["commitment"]:
            out["code"] = prefix + "_MISMATCH"
            out["verifiable"] = True
            out["message"] = (
                "recomputing the question at %d against head %d "
                "does not reproduce the attestation sealed at %d"
                % (e["seq"], hseq, e["seq"]))
            return out
        out["valid"] = True
        out["verifiable"] = True
        out["stale"] = len(self._entries) > e["seq"]
        out["message"] = (
            "the attestation reproduces exactly against head %d"
            "%s" % (hseq, "; the store has since moved to %d"
                    % len(self._entries) if out["stale"] else ""))
        return out

    def verify_query_receipt(self, seq):
        """Judge the sealed query receipt at `seq` by recompute
        (see _judge_attestation for the three verdicts). The
        receipt also reports the CURRENT head alongside its own,
        so 'true then' is never confused with 'true now'."""
        e = self.entry(seq)
        if e is None:
            raise Fault("NO_SUCH_ENTRY", "no entry %d" % seq)
        if e["kind"] != "query":
            raise Fault("NOT_A_QUERY_RECEIPT",
                        "entry %d is a %s entry, not a query "
                        "receipt" % (seq, e["kind"]))
        return self._judge_attestation(e, "QUERY_RECEIPT")

    # -- derived views (v4) -----------------------------------------
    # A view is a named, sealed materialization: the answer to a
    # question, stored as an attestation over references (seq +
    # payload hash), never over payload bytes — the chain holds
    # no payloads, views included. Reading a view resolves its
    # references against today's store and states its freshness;
    # a view whose sources have departed says so by name instead
    # of answering from ghosts.

    @_seal_locked
    def build_view(self, name, query):
        """Run `query` now and seal its answer as a `view` entry
        under `name`. Rebuilding the same name seals a new entry;
        the latest is the view, the earlier ones are its history.
        Returns the sealed entry."""
        self._require_writable()
        self._require_no_batch("build_view")
        if not isinstance(name, str) or not name:
            raise Fault("BAD_VIEW", "a view has a name (text)")
        nq = _normalize_query(query)
        if nq.get("join") is not None:
            raise Fault("BAD_VIEW",
                        "a view over a join query is a named "
                        "deferral in v7: a view's references are "
                        "single seqs by design, and pair "
                        "references in views are their own stone "
                        "(DESIGN v7)")
        res = self._execute_query(nq, plan="auto")
        refs = _refs_of(res)
        entry = {"seq": self._next_seq, "ts": time.time(),
                 "kind": "view", "name": name, "query": nq,
                 "derived_from_seq": res["head_seq"],
                 "derived_from_head": res["head"],
                 "plan": res["plan"], "matched": res["matched"],
                 "refs": refs, "aggregate": res["aggregate"],
                 "groups": res["groups"],
                 "commitment": _query_commitment(
                     nq, refs, res["aggregate"],
                     groups=res["groups"]),
                 "prev": self._head}
        self._seal(entry)
        return dict(entry)

    def _view_entry(self, name):
        for e in reversed(self._entries):
            if e["kind"] == "view" and e["name"] == name:
                return e
        raise Fault("NO_SUCH_VIEW", "no view named %r" % name)

    def read_view(self, name):
        """Read the latest view under `name`: its sealed answer,
        its freshness against the current head, and each source
        resolved against today's store. Status is one of
        "current", "stale" (the store moved on; sources intact),
        "sources_departed" (a source left under a lawful receipt
        — named, per source), "context_mismatch" / "context_gone"
        (the head the view derived from is not the head this
        chain holds — the view is not answered at all)."""
        e = self._view_entry(name)
        dseq = e["derived_from_seq"]
        out = {"name": name, "view": dict(e),
               "derived_from_seq": dseq,
               "current_seq": len(self._entries),
               "behind_by": len(self._entries) - e["seq"],
               "aggregate": e["aggregate"],
               "groups": e.get("groups"), "records": [],
               "departed": [], "status": None, "code": None,
               "fresh": False}
        if dseq > len(self._entries):
            out["status"] = "context_gone"
            out["code"] = "VIEW_CONTEXT_GONE"
            return out
        actual = self._entries[dseq - 1]["hash"] if dseq >= 1 \
            else GENESIS
        if actual != e["derived_from_head"]:
            out["status"] = "context_mismatch"
            out["code"] = "VIEW_CONTEXT_MISMATCH"
            return out
        for seq, _h in e["refs"]:
            src = self._entries[seq - 1]
            if seq in self._expired:
                out["departed"].append(
                    {"seq": seq, "status": "expired"})
                continue
            if seq in self._compacted:
                out["departed"].append(
                    {"seq": seq, "status": "compacted"})
                continue
            try:
                data = self._read_payload(src)
            except Fault as fe:
                out["departed"].append(
                    {"seq": seq, "status": fe.code.lower()})
                continue
            if data is None:
                out["departed"].append(
                    {"seq": seq, "status": "payload_missing"})
                continue
            if _sha256(data) != src["payload_hash"]:
                out["departed"].append(
                    {"seq": seq, "status": "payload_tampered"})
                continue
            rec = {"seq": seq, "kind": src["kind"],
                   "ts": src["ts"], "status": "ok", "value": data,
                   "entry": dict(src)}
            if src["kind"] == "put":
                rec["key"] = src["key"]
            else:
                rec["stream"] = src["stream"]
                rec["position"] = src.get("position")
            out["records"].append(rec)
        if out["departed"]:
            out["status"] = "sources_departed"
        elif out["behind_by"] > 0:
            out["status"] = "stale"
        else:
            out["status"] = "current"
        out["fresh"] = out["status"] == "current"
        return out

    def verify_view(self, name=None, seq=None):
        """Judge a view by recompute — the same three verdicts
        as a query receipt, under VIEW_ names. Takes the view's
        name (its latest sealing) or the sealing entry's seq."""
        if (name is None) == (seq is None):
            raise Fault("BAD_VIEW",
                        "verify_view takes exactly one of "
                        "name=/seq=")
        e = self._view_entry(name) if name is not None \
            else self.entry(seq)
        if e is None:
            raise Fault("NO_SUCH_ENTRY", "no entry %d" % seq)
        if e["kind"] != "view":
            raise Fault("NOT_A_VIEW",
                        "entry %d is a %s entry, not a view"
                        % (e["seq"], e["kind"]))
        return self._judge_attestation(e, "VIEW")

    def head(self):
        return self._head

    def entry(self, seq):
        """The sealed entry at a chain position, or None. (The
        replication checker judges a remote store by single
        entries; this is its reading glass.)"""
        if 1 <= seq <= len(self._entries):
            return dict(self._entries[seq - 1])
        return None

    def __len__(self):
        return len(self._entries)

    # -- verify ---------------------------------------------------------------

    def _attach_vfc_witness(self, result, witness_path=None,
                            pubkey=None):
        """REPAIR-WITNESS-001: perform the frontier cross-check
        (judge_witness) and carry its block on this verify
        result. A disagreement or an invalid witness is an
        error of this walk, named in the walk's own list; an
        absent or unavailable witness changes no internal
        verdict — its grade rides in the block, where the
        combined judges read it."""
        try:
            w = judge_witness(self.path,
                              witness_path=witness_path,
                              pubkey=pubkey)
        except Exception as e:  # a judge must answer, not crash
            w = {"status": "unavailable",
                 "grade": WITNESS_GRADE_UNAVAILABLE,
                 "source": None, "custody_class": None,
                 "fault": type(e).__name__, "coverage": None,
                 "stale": False}
        result["vfc_witness"] = w
        if w["status"] == "mismatch":
            result.setdefault("errors", []).append({
                "seq": None, "code": "WITNESS_MISMATCH",
                "message": "the chain does not reach the "
                           "frontier the witness attests "
                           "(witness counter %s, store VFC "
                           "counter %s)"
                           % (w.get("witness_counter"),
                              w.get("store_counter"))})
            result["valid"] = False
        elif w["status"] == "invalid":
            result.setdefault("errors", []).append({
                "seq": None, "code": w["fault"],
                "message": "the witness record is invalid on "
                           "its own terms: %s" % w["fault"]})
            result["valid"] = False
        return result

    def verify(self, pubkey=None, anchored=False,
               registry_url=None, witnesses=None,
               witness_path=None):
        """Walk the store exactly as it lies on disk. NEVER rewrites
        anything, and never reads payloads through the cache: the
        audit judges the disk, not the memory. Errors name the exact
        link; uncommitted scrap (torn tail, orphan payloads, an
        unsealed batch) is reported as scrap, not as corruption —
        the distinction is the design.

        pubkey (bytes) overrides the store's own key file for anchor
        checks, so a copy of the store WITHOUT identity.json can
        still be judged against a published public key.

        anchored=True additionally judges the chain against the
        head statement the Eri verify registry holds for this
        store's signer (see _judge_anchor): the verdict gains
        anchor_status / anchored_valid / anchor beside the local
        verdict, never merged into it. An unreachable registry
        reports UNWITNESSED — the anchored judgment is absent,
        and says so, rather than silently becoming a plain one."""
        errors, warnings = [], []
        scan = _scan_chain(self.chain_path)
        if scan.mid_fault is not None:
            errors.append(scan.mid_fault)
            result = {"valid": False, "entries": len(scan.entries),
                    "errors": errors, "warnings": warnings,
                    "torn_tail": scan.torn_tail,
                    "head": scan.entries[-1]["hash"] if scan.entries
                            else GENESIS,
                    "signed": False, "signer": None, "anchors": 0,
                    "signed_through": 0,
                    "encrypted": self._encrypted,
                    "content_checked": False,
                    "verification_policy": VERIFICATION_POLICY,
                    "signing_mode": self.signing_mode}
            self._attach_vfc_witness(result,
                                     witness_path=witness_path,
                                     pubkey=pubkey)
            result["declaration"] = _vbd_verify_declaration(
                self.path, result)
            return result
        entries = scan.entries
        by_seq = {e["seq"]: e for e in entries}
        expired = {}
        compacted = {}
        for e in entries:
            if e["kind"] == "compact":
                for r in e.get("removed", []):
                    compacted[r["seq"]] = e
        for e in entries:
            if e["kind"] != "expire":
                continue
            tgt = by_seq.get(e["target_seq"])
            if tgt is None or tgt["kind"] not in ("put", "append"):
                errors.append({"seq": e["seq"],
                               "code": "EXPIRY_OF_NOTHING",
                               "message": "expiry at %d names no payload "
                                          "entry" % e["seq"]})
            elif tgt["payload_hash"] != e["target_hash"]:
                errors.append({"seq": e["seq"],
                               "code": "EXPIRY_HASH_MISMATCH",
                               "message": "expiry at %d names hash %s, "
                                          "target holds %s"
                                          % (e["seq"], e["target_hash"],
                                             tgt["payload_hash"])})
            elif e["target_seq"] in expired:
                errors.append({"seq": e["seq"],
                               "code": "DUPLICATE_EXPIRY",
                               "message": "entry %d expired twice"
                                          % e["target_seq"]})
            else:
                expired[e["target_seq"]] = e
        # v5: payload bytes may live in segment files. Build the
        # location map from THIS scan's entries — never the open
        # store's in-memory state — plus a header scan of the
        # pending segment, whose records are committed payloads
        # whose manifest has not sealed yet. raw_bytes() is the
        # audit's only payload source: disk, as it lies.
        vseg = {}
        for e in entries:
            if e["kind"] == "segment":
                for r in e["records"]:
                    vseg[r["seq"]] = (e["file"], r["offset"],
                                      r["len"])
        pending_records = []
        pending_torn = 0
        pp = os.path.join(self.segment_dir, PENDING_SEGMENT)
        if os.path.exists(pp):
            pending_records, pending_torn = _scan_segment_file(pp)
        for (s, o, l) in pending_records:
            if s not in vseg:
                vseg[s] = (PENDING_SEGMENT, o, l)

        def raw_bytes(seq):
            loc = vseg.get(seq)
            if loc is not None:
                fname, off, ln = loc
                fp = os.path.join(self.segment_dir, fname)
                if not os.path.exists(fp):
                    return None
                with open(fp, "rb") as fh:
                    fh.seek(off)
                    data = fh.read(ln)
                return data if len(data) == ln else None
            p = self._payload_path(seq)
            if not os.path.exists(p):
                return None
            with open(p, "rb") as fh:
                return fh.read()

        content_checked = not self._encrypted
        for e in entries:
            if e["kind"] not in ("put", "append"):
                continue
            blob = raw_bytes(e["seq"])
            if e.get("enc"):
                # Encrypted at rest. The chain is judged as always;
                # the envelope is judged structurally without the
                # master key, and fully — tag plus plaintext hash —
                # with it. The verdict says which happened.
                if e["seq"] in expired:
                    if blob is not None:
                        warnings.append(
                            {"seq": e["seq"],
                             "code": "EXPIRY_PENDING_SCRUB",
                             "message": "entry %d is expired on the "
                                        "chain but its ciphertext "
                                        "still lies on disk; the "
                                        "next writable open "
                                        "completes the scrub"
                                        % e["seq"]})
                    continue
                if e["seq"] in compacted:
                    if blob is not None:
                        warnings.append(
                            {"seq": e["seq"],
                             "code": "COMPACT_PENDING_SCRUB",
                             "message": "entry %d is compacted on "
                                        "the chain but its "
                                        "ciphertext still lies on "
                                        "disk" % e["seq"]})
                    continue
                if blob is None:
                    errors.append(
                        {"seq": e["seq"], "code": "PAYLOAD_MISSING",
                         "message": "ciphertext for entry %d is "
                                    "gone and no expiry or "
                                    "compaction receipt attests its "
                                    "leaving" % e["seq"]})
                    continue
                kp = self._key_path(e["seq"])
                if not os.path.exists(kp):
                    errors.append(
                        {"seq": e["seq"],
                         "code": "RECORD_KEY_MISSING",
                         "message": "entry %d is live but its "
                                    "record key is gone — the "
                                    "payload can never be read "
                                    "again" % e["seq"]})
                    continue
                if self._master_key is not None:
                    content_checked = True
                    with open(kp, "rb") as f:
                        key_blob = f.read()
                    plain = None
                    last_fault = None
                    for master in self._master_keys:
                        try:
                            plain = _enc_open(
                                _unwrap_key(master, key_blob,
                                            e["seq"]),
                                blob, e["seq"])
                            break
                        except Fault as fe:
                            last_fault = fe
                    if plain is None:
                        errors.append(
                            {"seq": e["seq"],
                             "code": last_fault.code,
                             "message": last_fault.message})
                        continue
                    if _sha256(plain) != e["payload_hash"]:
                        errors.append(
                            {"seq": e["seq"],
                             "code": "PAYLOAD_HASH_MISMATCH",
                             "message": "decrypted payload at "
                                        "entry %d does not match "
                                        "its sealed hash" % e["seq"]})
                else:
                    try:
                        env = json.loads(blob.decode("utf-8"))
                        base64.b64decode(env["nonce"])
                        base64.b64decode(env["ct"])
                        base64.b64decode(env["tag"])
                    except Exception:
                        errors.append(
                            {"seq": e["seq"],
                             "code": "ENVELOPE_MALFORMED",
                             "message": "ciphertext at entry %d "
                                        "is not a well-formed "
                                        "encryption envelope"
                                        % e["seq"]})
                continue
            if blob is not None:
                data = blob
                if _sha256(data) != e["payload_hash"]:
                    errors.append({"seq": e["seq"],
                                   "code": "PAYLOAD_HASH_MISMATCH",
                                   "message": "payload at entry %d does "
                                              "not match its sealed hash"
                                              % e["seq"]})
                elif e["seq"] in expired:
                    warnings.append({"seq": e["seq"],
                                     "code": "EXPIRY_PENDING_SCRUB",
                                     "message": "entry %d is expired "
                                                "on the chain but its "
                                                "payload still lies on "
                                                "disk; the next writable "
                                                "open completes the "
                                                "scrub" % e["seq"]})
                elif e["seq"] in compacted:
                    warnings.append({"seq": e["seq"],
                                     "code": "COMPACT_PENDING_SCRUB",
                                     "message": "entry %d is compacted "
                                                "on the chain but its "
                                                "payload still lies on "
                                                "disk; the next writable "
                                                "open completes the "
                                                "scrub" % e["seq"]})
            else:
                if e["seq"] not in expired \
                        and e["seq"] not in compacted:
                    errors.append({"seq": e["seq"],
                                   "code": "PAYLOAD_MISSING",
                                   "message": "payload for entry %d is "
                                              "gone and no expiry "
                                              "receipt attests its "
                                              "leaving" % e["seq"]})
        # ---- checkpoints: recompute every snapshot from the real
        # entries. This is where a forged checkpoint is caught: the
        # fast open path may trust a checkpoint; the audit does not.
        snap_live = set()
        for e in entries:
            if e["kind"] != "checkpoint":
                continue
            snap_live.add(e["seq"])
            snap_path = os.path.join(self.checkpoint_dir,
                                     str(e["seq"]))
            if not os.path.exists(snap_path):
                errors.append({"seq": e["seq"],
                               "code": "CHECKPOINT_SNAPSHOT_MISSING",
                               "message": "checkpoint at %d names a "
                                          "snapshot that is not on "
                                          "disk" % e["seq"]})
                continue
            with open(snap_path, "rb") as f:
                snap_raw = f.read()
            if _sha256(snap_raw) != e["snapshot_hash"]:
                errors.append({"seq": e["seq"],
                               "code": "CHECKPOINT_SNAPSHOT_MISMATCH",
                               "message": "snapshot for checkpoint at "
                                          "%d does not match its sealed "
                                          "hash" % e["seq"]})
                continue
            recomputed = _snapshot_bytes(
                entries[:e["covers_seq"]], e["covers_seq"])
            if _sha256(recomputed) != e["snapshot_hash"]:
                errors.append({"seq": e["seq"],
                               "code": "CHECKPOINT_STATE_MISMATCH",
                               "message": "the snapshot sealed at %d "
                                          "does not describe the "
                                          "entries it claims to cover"
                                          % e["seq"]})
            if e["covers_seq"] > 0 and \
                    by_seq[e["covers_seq"]]["hash"] != e["covers_head"]:
                errors.append({"seq": e["seq"],
                               "code": "CHECKPOINT_HEAD_MISMATCH",
                               "message": "checkpoint at %d attests "
                                          "head %s; entry %d holds %s"
                                          % (e["seq"], e["covers_head"],
                                             e["covers_seq"],
                                             by_seq[e["covers_seq"]]
                                             ["hash"])})
        if os.path.isdir(self.checkpoint_dir):
            for name in sorted(os.listdir(self.checkpoint_dir)):
                if name.startswith(".tmp-"):
                    warnings.append({"seq": None,
                                     "code": "TEMP_CHECKPOINT",
                                     "message": "uncommitted snapshot "
                                                "temp file %s" % name})
                elif name.isdigit() and int(name) not in snap_live:
                    warnings.append({"seq": int(name),
                                     "code": "ORPHAN_CHECKPOINT",
                                     "message": "snapshot %s has no "
                                                "committed checkpoint "
                                                "entry; it was never "
                                                "committed" % name})
        if scan.torn_tail is not None:
            warnings.append({"seq": None, "code": "TORN_TAIL",
                             "message": "%d uncommitted bytes at "
                                        "offset %d were never "
                                        "committed; only a writable "
                                        "open clears them"
                                        % (scan.torn_tail["bytes"],
                                           scan.torn_tail["offset"])})
        if scan.unsealed_batch is not None:
            warnings.append({"seq": None, "code": "BATCH_UNSEALED",
                             "message": "batch %r left %d entries "
                                        "chained but never sealed "
                                        "(no end marker); they were "
                                        "never committed"
                                        % (scan.unsealed_batch["batch"],
                                           scan.unsealed_batch
                                           ["entries"])})
        if os.path.isdir(self.payload_dir):
            live = {e["seq"] for e in entries
                    if e["kind"] in ("put", "append")}
            for name in sorted(os.listdir(self.payload_dir)):
                if name.startswith(".tmp-"):
                    warnings.append({"seq": None,
                                     "code": "TEMP_PAYLOAD",
                                     "message": "uncommitted payload "
                                                "temp file %s" % name})
                elif name.isdigit() and int(name) not in live:
                    warnings.append({"seq": int(name),
                                     "code": "ORPHAN_PAYLOAD",
                                     "message": "payload %s has no "
                                                "committed entry; it was "
                                                "never committed" % name})
        # ---- compaction + indexes (v3): the summary and the map
        # are judged against the real entries, never trusted.
        seen_compacted = {}
        for e in entries:
            if e["kind"] != "compact":
                continue
            if e.get("removed_count") != len(e.get("removed", [])):
                errors.append({"seq": e["seq"],
                               "code": "COMPACT_COUNT_MISMATCH",
                               "message": "compact entry at %d "
                                          "claims %r removals, "
                                          "lists %d"
                                          % (e["seq"],
                                             e.get("removed_count"),
                                             len(e.get("removed",
                                                       [])))})
            for r in e.get("removed", []):
                tgt = by_seq.get(r["seq"])
                if tgt is None or tgt["kind"] not in ("put",
                                                      "append"):
                    errors.append({"seq": e["seq"],
                                   "code": "COMPACT_OF_NOTHING",
                                   "message": "compact entry at %d "
                                              "names entry %r, "
                                              "which holds no payload"
                                              % (e["seq"], r["seq"])})
                elif tgt["payload_hash"] != r["payload_hash"]:
                    errors.append({"seq": e["seq"],
                                   "code": "COMPACT_HASH_MISMATCH",
                                   "message": "compact entry at %d "
                                              "summarizes entry %d "
                                              "with hash %s; the "
                                              "entry holds %s"
                                              % (e["seq"], r["seq"],
                                                 r["payload_hash"],
                                                 tgt["payload_hash"])})
                elif r["seq"] in seen_compacted:
                    errors.append({"seq": e["seq"],
                                   "code": "COMPACT_DUPLICATE",
                                   "message": "entry %d is "
                                              "summarized by two "
                                              "compact entries"
                                              % r["seq"]})
                else:
                    seen_compacted[r["seq"]] = e
                if r["seq"] >= e.get("horizon", 0):
                    errors.append({"seq": e["seq"],
                                   "code": "COMPACT_BEYOND_HORIZON",
                                   "message": "compact entry at %d "
                                              "summarizes entry %d, "
                                              "which is not before "
                                              "its horizon %r"
                                              % (e["seq"], r["seq"],
                                                 e.get("horizon"))})
        for e in entries:
            if e["kind"] != "index":
                continue
            recomputed, _m = self._index_content(
                entries, e["field"], e["covers_seq"])
            if _sha256(recomputed) != e["index_hash"]:
                errors.append({"seq": e["seq"],
                               "code": "INDEX_STATE_MISMATCH",
                               "message": "the index sealed at %d "
                                          "does not describe the "
                                          "entries it claims to "
                                          "cover" % e["seq"]})
                continue
            ipath = self._index_path(e["field"])
            if not os.path.exists(ipath):
                # Only the LATEST index per field has a file; an
                # older entry's file was replaced by design.
                latest = max(x["seq"] for x in entries
                             if x["kind"] == "index"
                             and x["field"] == e["field"])
                if e["seq"] == latest:
                    errors.append({"seq": e["seq"],
                                   "code": "INDEX_FILE_MISSING",
                                   "message": "index at %d names "
                                              "an index file that "
                                              "is not on disk"
                                              % e["seq"]})
                continue
            with open(ipath, "rb") as f:
                if _sha256(f.read()) != e["index_hash"]:
                    latest = max(x["seq"] for x in entries
                                 if x["kind"] == "index"
                                 and x["field"] == e["field"])
                    if e["seq"] == latest:
                        errors.append(
                            {"seq": e["seq"],
                             "code": "INDEX_FILE_MISMATCH",
                             "message": "the index file for %r "
                                        "does not match the hash "
                                        "sealed at %d"
                                        % (e["field"], e["seq"])})
        # ---- segments (v5): a manifest is judged the way a
        # checkpoint is — its file's hash recomputed, its records
        # walked against the real entries. A superseded manifest
        # is history (its file should be gone; the orphan rule
        # below names it if it is not). The pending segment is
        # unsealed by definition: its torn tail and its records
        # naming no committed entry are scrap, reported as such.
        seg_superseded = {e["supersedes"] for e in entries
                          if e["kind"] == "segment"
                          and e.get("supersedes")}
        seg_live_files = set()
        for e in entries:
            if e["kind"] != "segment" or e["seq"] in seg_superseded:
                continue
            seg_live_files.add(e["file"])
            fp = os.path.join(self.segment_dir, e["file"])
            if not os.path.exists(fp):
                errors.append({"seq": e["seq"],
                               "code": "SEGMENT_MISSING",
                               "message": "segment manifest at %d "
                                          "names file %s, which "
                                          "is not on disk"
                                          % (e["seq"], e["file"])})
                continue
            with open(fp, "rb") as fh:
                seg_blob = fh.read()
            if _sha256(seg_blob) != e["seg_hash"]:
                errors.append({"seq": e["seq"],
                               "code": "SEGMENT_HASH_MISMATCH",
                               "message": "segment file %s does "
                                          "not match the hash "
                                          "sealed at %d"
                                          % (e["file"], e["seq"])})
                continue
            want_size = sum(16 + r["len"] for r in e["records"])
            if len(seg_blob) != want_size:
                errors.append({"seq": e["seq"],
                               "code": "SEGMENT_SIZE_MISMATCH",
                               "message": "segment file %s holds "
                                          "%d bytes; its manifest "
                                          "at %d describes %d"
                                          % (e["file"], len(seg_blob),
                                             e["seq"], want_size)})
            for r in e["records"]:
                tgt = by_seq.get(r["seq"])
                if tgt is None or tgt["kind"] not in ("put",
                                                      "append"):
                    errors.append({"seq": e["seq"],
                                   "code": "SEGMENT_OF_NOTHING",
                                   "message": "segment manifest "
                                              "at %d names entry "
                                              "%r, which holds no "
                                              "payload"
                                              % (e["seq"], r["seq"])})
                    continue
                hdr = seg_blob[r["offset"] - 16:r["offset"]]
                rec = seg_blob[r["offset"]:
                               r["offset"] + r["len"]]
                if len(hdr) < 16 or len(rec) != r["len"] \
                        or struct.unpack(">QQ", hdr) \
                        != (r["seq"], r["len"]):
                    errors.append({"seq": e["seq"],
                                   "code":
                                       "SEGMENT_RECORD_MISMATCH",
                                   "message": "record for entry "
                                              "%d in segment %s "
                                              "does not lie where "
                                              "its manifest at %d "
                                              "says"
                                              % (r["seq"], e["file"],
                                                 e["seq"])})
                elif not tgt.get("enc") \
                        and _sha256(rec) != tgt["payload_hash"]:
                    errors.append({"seq": e["seq"],
                                   "code":
                                       "SEGMENT_RECORD_MISMATCH",
                                   "message": "record for entry "
                                              "%d in segment %s "
                                              "does not match its "
                                              "sealed payload hash"
                                              % (r["seq"], e["file"])})
        if pending_torn:
            warnings.append({"seq": None,
                             "code": "SEGMENT_TORN_TAIL",
                             "message": "%d uncommitted bytes at "
                                        "the pending segment's "
                                        "tail were never sealed by "
                                        "any manifest; only a "
                                        "writable open clears them"
                                        % pending_torn})
        live_seqs = {e["seq"] for e in entries
                     if e["kind"] in ("put", "append")}
        for (s, o, l) in pending_records:
            if s not in live_seqs:
                warnings.append({"seq": s,
                                 "code": "SEGMENT_ORPHAN_RECORD",
                                 "message": "pending segment "
                                            "record %d names no "
                                            "committed entry; it "
                                            "was never committed"
                                            % s})
        if os.path.isdir(self.segment_dir):
            for name in sorted(os.listdir(self.segment_dir)):
                if name == PENDING_SEGMENT or ".tmp-" in name:
                    continue
                if name not in seg_live_files:
                    warnings.append({"seq": None,
                                     "code": "ORPHAN_SEGMENT",
                                     "message": "segment file %s "
                                                "is named by no "
                                                "live manifest; "
                                                "it was superseded "
                                                "or never sealed"
                                                % name})
        # ---- key rotation (v5): a begin with no done is a named
        # state, not a corruption — the store is mid-act, its
        # record keys wrapped under two masters, and the warning
        # says exactly what finishing takes.
        rotations = [e for e in entries
                     if e["kind"] == "keyrotate"]
        if rotations and rotations[-1].get("phase") == "begin":
            b = rotations[-1]
            warnings.append(
                {"seq": b["seq"], "code": "KEY_ROTATION_INCOMPLETE",
                 "message": "a master-key rotation began at entry "
                            "%d (key %s -> key %s, %d records) and "
                            "never sealed its done entry: record "
                            "keys are wrapped under BOTH masters, "
                            "and reading every record requires "
                            "both keys (the new one in the key "
                            "variable, the old one in its _PREV "
                            "twin); finish or reverse it by "
                            "calling rotate_master_key with both "
                            "keys in hand"
                            % (b["seq"], b.get("from_key"),
                               b.get("to_key"), b.get("records", 0))})
        # ---- query receipts + derived views (v4): an attestation
        # is judged by RECOMPUTE, the index/checkpoint discipline
        # applied to answers. A recompute that disagrees is an
        # error (QUERY_RECEIPT_MISMATCH / VIEW_MISMATCH — forgery,
        # or a context that is not the attested one); a recompute
        # whose evidence has since departed under lawful receipts
        # is a WARNING (…_UNVERIFIABLE): deletion is a right this
        # store grants, so the attestation is unjudgeable now, not
        # false. The head each attestation names is checked
        # against the chain first, exactly as a checkpoint's is.
        for e in entries:
            if e["kind"] not in ("query", "view"):
                continue
            prefix = "QUERY_RECEIPT" if e["kind"] == "query" \
                else "VIEW"
            if e["kind"] == "query":
                hseq, hhash = e["head_seq"], e["head"]
            else:
                hseq, hhash = e["derived_from_seq"], \
                    e["derived_from_head"]
            if hseq >= e["seq"] or hseq < 0 \
                    or (hseq >= 1
                        and by_seq[hseq]["hash"] != hhash) \
                    or (hseq == 0 and hhash != GENESIS):
                errors.append(
                    {"seq": e["seq"],
                     "code": prefix + "_HEAD_MISMATCH",
                     "message": "the %s at %d names head %s at %d; "
                                "the chain holds a different head "
                                "there" % (e["kind"], e["seq"],
                                           hhash, hseq)})
                continue
            verdict = self._judge_attestation(e, prefix)
            if verdict["code"] == prefix + "_MISMATCH":
                errors.append(
                    {"seq": e["seq"], "code": verdict["code"],
                     "message": verdict["message"]})
            elif verdict["code"] == prefix + "_UNVERIFIABLE":
                warnings.append(
                    {"seq": e["seq"], "code": verdict["code"],
                     "message": verdict["message"]})
            elif verdict["code"] is not None:
                errors.append(
                    {"seq": e["seq"], "code": verdict["code"],
                     "message": verdict["message"]})
        # ---- anchors: authorship. Checked only over anchor
        # entries, so the cost is (entries / anchor_every) signature
        # verifications, never one per entry.
        anchors = [e for e in entries if e["kind"] == "anchor"]
        pk = pubkey
        if pk is None and self._public is not None:
            pk = self._public
        signed = bool(anchors) or pk is not None
        signer = identity_string(pk) if pk is not None else None
        signed_through = 0
        if anchors and pk is None:
            errors.append({"seq": anchors[0]["seq"],
                           "code": "SIGNER_MISSING",
                           "message": "the chain carries %d signed "
                                      "anchors but no public key is "
                                      "available to judge them; the "
                                      "store's identity.json is gone "
                                      "and no --pubkey was given"
                                      % len(anchors)})
        elif anchors:
            for e in anchors:
                if e.get("signer") != signer:
                    errors.append({"seq": e["seq"],
                                   "code": "ANCHOR_SIGNER_MISMATCH",
                                   "message": "anchor at %d claims "
                                              "signer %s; the key in "
                                              "hand is %s"
                                              % (e["seq"],
                                                 e.get("signer"),
                                                 signer)})
                    continue
                if e.get("covers_seq") != e["seq"] - 1:
                    errors.append({"seq": e["seq"],
                                   "code": "ANCHOR_COVERS_MISMATCH",
                                   "message": "anchor at %d claims to "
                                              "cover entry %r; an "
                                              "anchor covers the entry "
                                              "before it"
                                              % (e["seq"],
                                                 e.get("covers_seq"))})
                    continue
                tgt = by_seq.get(e["covers_seq"])
                if tgt is None or tgt["hash"] != e.get("head"):
                    errors.append({"seq": e["seq"],
                                   "code": "ANCHOR_HEAD_MISMATCH",
                                   "message": "anchor at %d attests "
                                              "head %s; entry %d "
                                              "holds %s"
                                              % (e["seq"], e.get("head"),
                                                 e["covers_seq"],
                                                 tgt["hash"] if tgt
                                                 else None)})
                    continue
                try:
                    sig = bytes.fromhex(e.get("sig", ""))
                except Exception:
                    sig = b""
                if not ed_checkvalid(
                        sig,
                        _anchor_message(e["signer"], e["covers_seq"],
                                        e["head"]),
                        pk):
                    errors.append({"seq": e["seq"],
                                   "code": "ANCHOR_SIGNATURE_INVALID",
                                   "message": "the signature on the "
                                              "anchor at %d does not "
                                              "verify under %s"
                                              % (e["seq"], signer)})
                    continue
                signed_through = max(signed_through, e["covers_seq"])
        result = {"valid": not errors, "entries": len(entries),
                  "errors": errors, "warnings": warnings,
                  "torn_tail": scan.torn_tail,
                  "head": entries[-1]["hash"] if entries else GENESIS,
                  "signed": signed, "signer": signer,
                  "anchors": len(anchors),
                  "signed_through": signed_through,
                  "encrypted": self._encrypted,
                  "content_checked": content_checked,
                  "verification_policy": VERIFICATION_POLICY,
                  "signing_mode": self.signing_mode}
        if anchored:
            av, ainfo = self._judge_anchor(registry_url, pk,
                                           entries, not errors)
            result["anchored_valid"] = av
            result["anchor_status"] = ainfo["status"]
            result["anchor"] = ainfo
        if witnesses:
            # v6 item 1: judge against EVERY witness named, each
            # in its own words, beside the local verdict. Two
            # witnesses holding DIFFERENT statements for this
            # signer is a fact to report, never a tie to break:
            # the verdict gains witness_disagreement naming both
            # witnesses and both held heads, and dual_valid is
            # true only when every witness that could be asked
            # AGREES with this chain.
            wout = []
            for wurl in witnesses:
                wv, winfo = self._judge_anchor(wurl, pk, entries,
                                               not errors)
                wout.append({"witness": winfo["registry"],
                             "status": winfo["status"],
                             "valid": wv,
                             "held": winfo.get("held"),
                             "detail": winfo.get("detail")})
            result["witnesses"] = wout
            # A DISAGREEMENT is a contradiction, not a stagger:
            # two witnesses holding different heads for the SAME
            # signed position, or two witnesses judging THIS chain
            # incompatibly (one AGREES, another names it beyond
            # its anchor or its held statement invalid). Witnesses
            # merely holding different positions, both agreeing
            # with this chain, are staggered, not in disagreement
            # — each held head stands in the list above for anyone
            # to read.
            held = [(w["witness"], (w["held"] or {}).get(
                        "signed_through"),
                     (w["held"] or {}).get("head"))
                    for w in wout if w["held"]]
            disagreements = []
            for i in range(len(held)):
                for j in range(i + 1, len(held)):
                    if held[i][1] == held[j][1] \
                            and held[i][2] != held[j][2]:
                        disagreements.append({
                            "kind": "conflicting_heads",
                            "position": held[i][1],
                            "witness_a": held[i][0],
                            "head_a": held[i][2],
                            "witness_b": held[j][0],
                            "head_b": held[j][2]})
            agreeing = [w for w in wout if w["status"] == "AGREES"]
            contradicting = [w for w in wout if w["status"] in
                             ("HEAD_BEYOND_ANCHOR",
                              "ANCHOR_SIGNATURE_INVALID")]
            if agreeing and contradicting:
                for a in agreeing:
                    for c in contradicting:
                        disagreements.append({
                            "kind": "contradictory_judgments",
                            "witness_a": a["witness"],
                            "status_a": a["status"],
                            "witness_b": c["witness"],
                            "status_b": c["status"]})
            result["witness_disagreement"] = disagreements or None
            result["dual_valid"] = bool(wout) and all(
                w["status"] == "AGREES" and w["valid"]
                for w in wout) and not disagreements
        self._attach_vfc_witness(result,
                                 witness_path=witness_path,
                                 pubkey=pubkey)
        result["declaration"] = _vbd_verify_declaration(
            self.path, result)
        return result

    def verify_delta(self):
        """Delta verification (v6 item 3): judge the chain against
        its latest sealed checkpoint, fully judging only what came
        after it. The checkpoint is not trusted on its say-so: its
        snapshot file must hash to the value the checkpoint entry
        sealed (a forged snapshot is CHECKPOINT_SNAPSHOT_MISMATCH),
        and every snapshot entry's hash is cross-checked against
        the disk-scanned chain (a snapshot describing a different
        chain is CHECKPOINT_STATE_MISMATCH). The chain itself —
        every entry's hash and linkage — is walked in full: that
        walk is cheap and is never skipped.

        WHAT DELTA DOES NOT JUDGE, by name: payload BYTES at or
        before the checkpoint. The checkpoint attests entry
        metadata; payload content in the checkpointed region is
        judged by FULL verify only. THE RULE, stated as a rule:
        a full verify runs on the standing schedule (daily, and
        before any anchored judgment is relied upon); delta verify
        is the between-schedule judge — it proves the tail is
        sound and the checkpoint is honest, and its verdict
        carries payloads_checked_through so no reader can mistake
        its scope. Anchor signatures are checked in full (they
        are few and cheap); query/view attestations are re-judged
        only when sealed after the checkpoint.

        Runs on an opened store; the disk scan is its chain
        source, exactly as verify()'s is."""
        errors, warnings = [], []
        scan = _scan_chain(self.chain_path)
        if scan.mid_fault is not None:
            return {"valid": False, "mode": "delta",
                    "entries": len(scan.entries),
                    "errors": [scan.mid_fault], "warnings": warnings,
                    "head": scan.entries[-1]["hash"] if scan.entries
                            else GENESIS,
                    "checkpoint_seq": None,
                    "payloads_checked": 0, "payloads_skipped": 0}
        entries = scan.entries
        ck = None
        for e in entries:
            if e["kind"] == "checkpoint":
                ck = e
        if ck is None:
            raise Fault("NO_CHECKPOINT",
                        "delta verify needs a sealed checkpoint; "
                        "this chain has none — run checkpoint() "
                        "or judge it with a full verify")
        C = ck["covers_seq"]
        snap_path = os.path.join(self.checkpoint_dir, str(ck["seq"]))
        if not os.path.exists(snap_path):
            errors.append({"seq": ck["seq"],
                           "code": "CHECKPOINT_FILE_MISSING",
                           "message": "checkpoint at %d names a "
                                      "snapshot file that is gone"
                                      % ck["seq"]})
            snap_entries = None
        else:
            with open(snap_path, "rb") as f:
                snap_raw = f.read()
            if _sha256(snap_raw) != ck["snapshot_hash"]:
                errors.append({"seq": ck["seq"],
                               "code": "CHECKPOINT_SNAPSHOT_MISMATCH",
                               "message": "the snapshot for "
                                          "checkpoint %d does not "
                                          "hash to the value its "
                                          "entry sealed — a forged "
                                          "checkpoint is refused, "
                                          "not followed"
                                          % ck["seq"]})
                snap_entries = None
            else:
                snap = json.loads(snap_raw.decode("utf-8"))
                snap_entries = snap.get("entries") or []
                if snap.get("covers_seq") != C \
                        or len(snap_entries) != C:
                    errors.append({"seq": ck["seq"],
                                   "code": "CHECKPOINT_STATE_MISMATCH",
                                   "message": "snapshot covers %s "
                                              "entries; its entry "
                                              "sealed %d"
                                              % (snap.get("covers_seq"),
                                                 C)})
                else:
                    for i, se in enumerate(snap_entries):
                        if se.get("hash") != entries[i]["hash"] \
                                or se.get("seq") != entries[i]["seq"]:
                            errors.append({
                                "seq": entries[i]["seq"],
                                "code": "CHECKPOINT_STATE_MISMATCH",
                                "message": "snapshot entry %d "
                                           "describes a different "
                                           "chain than the disk "
                                           "holds" % entries[i]["seq"]})
                            break
        # payload source, disk as it lies (the verify() machinery,
        # scoped): segment locations from THIS scan's entries.
        vseg = {}
        for e in entries:
            if e["kind"] == "segment":
                for r in e["records"]:
                    vseg[r["seq"]] = (e["file"], r["offset"],
                                      r["len"])
        pp = os.path.join(self.segment_dir, PENDING_SEGMENT)
        if os.path.exists(pp):
            for (sq, off, ln) in _scan_segment_file(pp)[0]:
                if sq not in vseg:
                    vseg[sq] = (PENDING_SEGMENT, off, ln)

        def raw_bytes(seq):
            loc = vseg.get(seq)
            if loc is not None:
                fname, off, ln = loc
                fp = os.path.join(self.segment_dir, fname)
                if not os.path.exists(fp):
                    return None
                with open(fp, "rb") as fh:
                    fh.seek(off)
                    data = fh.read(ln)
                return data if len(data) == ln else None
            p = self._payload_path(seq)
            if not os.path.exists(p):
                return None
            with open(p, "rb") as fh:
                return fh.read()

        expired = {e["target_seq"] for e in entries
                   if e["kind"] == "expire"}
        checked = skipped = 0
        content_checked = not self._encrypted \
            or self._master_key is not None
        for e in entries:
            if e["kind"] not in ("put", "append"):
                continue
            if e["seq"] <= C:
                skipped += 1
                continue
            checked += 1
            if e["seq"] in expired:
                continue
            blob = raw_bytes(e["seq"])
            if blob is None:
                errors.append({"seq": e["seq"],
                               "code": "PAYLOAD_MISSING",
                               "message": "entry %d is live past "
                                          "the checkpoint but its "
                                          "payload is gone"
                                          % e["seq"]})
                continue
            if e.get("enc"):
                if self._master_key is None:
                    continue
                try:
                    rk = self._record_key(e["seq"])
                    data = _enc_open(rk, blob, e["seq"])
                except Fault as fe:
                    errors.append({"seq": e["seq"],
                                   "code": fe.code,
                                   "message": fe.message})
                    continue
                if _sha256(data) != e["payload_hash"]:
                    errors.append({"seq": e["seq"],
                                   "code": "PAYLOAD_HASH_MISMATCH",
                                   "message": "entry %d's payload "
                                              "does not hash to its "
                                              "sealed hash"
                                              % e["seq"]})
            elif _sha256(blob) != e["payload_hash"]:
                errors.append({"seq": e["seq"],
                               "code": "PAYLOAD_HASH_MISMATCH",
                               "message": "entry %d's payload does "
                                          "not hash to its sealed "
                                          "hash" % e["seq"]})
        # anchors: signatures judged in full — few, and cheap.
        signed_through = 0
        pk = self._public
        if self.signer is not None and pk is not None:
            for e in entries:
                if e["kind"] != "anchor":
                    continue
                try:
                    sig = bytes.fromhex(e.get("sig", ""))
                except Exception:
                    sig = b""
                if not ed_checkvalid(
                        sig, _anchor_message(e["signer"],
                                             e["covers_seq"],
                                             e["head"]), pk):
                    errors.append({"seq": e["seq"],
                                   "code": "ANCHOR_SIGNATURE_INVALID",
                                   "message": "anchor at %d does "
                                              "not verify under %s"
                                              % (e["seq"],
                                                 self.signer)})
                    continue
                signed_through = max(signed_through,
                                     e["covers_seq"])
        # attestations sealed after the checkpoint: re-judged.
        att_judged = att_skipped = 0
        for e in entries:
            if e["kind"] not in ("query", "view"):
                continue
            if e["seq"] <= C:
                att_skipped += 1
                continue
            att_judged += 1
            oe = self.entry(e["seq"])
            if oe is None:
                continue
            out = self._judge_attestation(oe, "QUERY_RECEIPT"
                                          if e["kind"] == "query"
                                          else "VIEW")
            if out["code"] and out["code"].endswith("_UNVERIFIABLE"):
                warnings.append({"seq": e["seq"],
                                 "code": out["code"],
                                 "message": out["message"]})
            elif not out["valid"]:
                errors.append({"seq": e["seq"],
                               "code": out["code"] or "MISMATCH",
                               "message": out["message"]})
        return {"valid": not errors, "mode": "delta",
                "entries": len(entries),
                "head": entries[-1]["hash"] if entries else GENESIS,
                "checkpoint_seq": C,
                "checkpoint_entry": ck["seq"],
                "payloads_checked": checked,
                "payloads_checked_through": C,
                "payloads_skipped": skipped,
                "attestations_judged": att_judged,
                "attestations_skipped": att_skipped,
                "signed_through": signed_through,
                "content_checked": content_checked,
                "errors": errors, "warnings": warnings,
                "full_verify_rule": "delta verify does not judge "
                    "payload bytes at or before its checkpoint; "
                    "a full verify runs daily and before any "
                    "anchored judgment is relied on"}


class _BatchContext:
    def __init__(self, store, max_entries):
        self._store = store
        self._max = max_entries

    def __enter__(self):
        self._store.begin_batch(self._max)
        return self._store

    def __exit__(self, exc_type, *exc):
        # The batch may already be closed from inside the block —
        # a put(sync=True) commits and closes it by design.
        if self._store._batch is not None:
            if exc_type is None:
                self._store.commit_batch()
            else:
                self._store.rollback_batch()
        return False



# ------------------------------------------------- the guard (v9)
# Verify-before-write, adopted into the store Dec 24, 2026 from
# Memory Trial 002's candidate module (TRIAL-002-EVIDENCE/
# write_guard.py). The trial module judged a store from outside;
# here the same judgments are the store's own policy:
# tail_status is how a writable open judges the disk, and
# quarantine_unverified_tail is the one named repair the
# refusal prescribes. One adaptation from the trial code,
# stated: chain entries are read through the store's own scan
# (_scan_chain), so a torn tail yields the valid prefix instead
# of a parse failure — the entries judged are the same for any
# well-formed chain.

GUARD_REPAIR_NAME = "quarantine_unverified_tail"


def _read_last_chain_entry(chain_path):
    """The last entry in the chain file, or None when it holds
    none. A last line that does not parse (a torn or foreign
    tail) raises ValueError — the caller treats an unparseable
    head as a head it cannot account for."""
    size = os.path.getsize(chain_path)
    if size == 0:
        return None
    with open(chain_path, "rb") as fh:
        fh.seek(max(0, size - 4 * 1024 * 1024))
        data = fh.read()
    lines = [l for l in data.split(b"\n") if l.strip()]
    if not lines:
        return None
    return json.loads(lines[-1])


def tail_status(path):
    """Judge the store exactly as it lies on disk, on a fresh
    read-only open. Returns the chain's verification verdict
    and the precise extent of any unverified tail."""
    s = Store.open(path, writable=False)
    try:
        v = s.verify()
    finally:
        s.close()
    entries = _scan_chain(os.path.join(path, CHAIN_FILE)).entries
    head_seq = entries[-1]["seq"] if entries else 0
    signed_through = v["signed_through"] or 0
    beyond = [e["seq"] for e in entries
              if e["kind"] != "anchor" and e["seq"] > signed_through]
    return {"valid": v["valid"],
            "entries": v["entries"],
            "signer": v["signer"],
            "signed_through": signed_through,
            "head_seq": head_seq,
            "errors": [{"seq": e.get("seq"), "code": e.get("code"),
                        "message": e.get("message")}
                       for e in v["errors"]],
            "unverified_tail_seqs": beyond,
            "tail_unverified": bool(v["errors"]) or bool(beyond)}


def quarantine_unverified_tail(path, quarantine_dir):
    """The named repair: preserve every chain entry beyond the
    last sealing anchor, and the payload bytes they name,
    byte-for-byte in a quarantine directory (they are evidence,
    not rubbish); truncate the chain to that anchor; re-verify.
    Writes may then resume. What quarantine cannot do is tell
    a forged tail entry from a legitimate-but-unsigned one —
    that indistinguishability is precisely why the tail had to
    be refused. The cost of the repair is the unsigned tail's
    entries, whoever wrote them.

    Refuses to run while a writer holds the store: the repair
    is file surgery, never performed under a live session."""
    lock_path = os.path.join(path, LOCK_FILE)
    if os.path.exists(lock_path):
        fd = os.open(lock_path, os.O_RDWR)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise Fault("STORE_LOCKED",
                            "a writer holds %s; the repair runs "
                            "only on a quiesced store" % path)
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
    st = tail_status(path)
    entries = _scan_chain(os.path.join(path, CHAIN_FILE)).entries
    signed_through = st["signed_through"]
    # The cutoff is the anchor that seals signed_through.
    cutoff = None
    for e in entries:
        if e["kind"] == "anchor" \
                and e.get("covers_seq") == signed_through:
            cutoff = e["seq"]
    if cutoff is None:
        # No anchor seals anything: the whole chain is tail.
        cutoff = 0
    kept = [e for e in entries if e["seq"] <= cutoff]
    dropped = [e for e in entries if e["seq"] > cutoff]
    os.makedirs(quarantine_dir, exist_ok=True)
    # Preserve the dropped chain lines byte-for-byte.
    raw = open(os.path.join(path, CHAIN_FILE),
               "rb").read().splitlines(keepends=True)
    with open(os.path.join(quarantine_dir,
                           "chain-tail.jsonl"), "wb") as fh:
        for e, line in zip(entries, raw):
            if e["seq"] > cutoff:
                fh.write(line)
    # Preserve the dropped entries' payload bytes.
    preserved_payloads = []
    for e in dropped:
        if e["kind"] == "anchor":
            continue
        src = os.path.join(path, PAYLOAD_DIR, str(e["seq"]))
        if os.path.exists(src):
            dst = os.path.join(quarantine_dir,
                               "payload-%d" % e["seq"])
            shutil.copy2(src, dst)
            preserved_payloads.append(
                {"seq": e["seq"], "file": os.path.basename(dst),
                 "payload_hash": e.get("payload_hash")})
            os.remove(src)
    # Packed layout: a dropped record's bytes live inside a
    # segment file it shares with kept records; preserve every
    # segment file that holds a dropped record, whole. (The
    # segment itself stays in place — kept records live there
    # too; the quarantine copy is the evidence.)
    seg_dir = os.path.join(path, SEGMENT_DIR)
    if dropped and os.path.isdir(seg_dir):
        s = Store.open(path, writable=False)
        try:
            segmap = dict(s._seg_map)
        finally:
            s.close()
        seen = []
        for e in dropped:
            loc = segmap.get(e["seq"])
            if loc and loc[0] not in seen:
                seen.append(loc[0])
        for name in seen:
            src = os.path.join(seg_dir, name)
            if os.path.exists(src):
                dst = os.path.join(quarantine_dir,
                                   "segment-" + name)
                shutil.copy2(src, dst)
                preserved_payloads.append(
                    {"segment": name,
                     "file": os.path.basename(dst)})
    # Truncate the chain to the cutoff, byte-exact prefix.
    with open(os.path.join(path, CHAIN_FILE), "wb") as fh:
        for e, line in zip(entries, raw):
            if e["seq"] <= cutoff:
                fh.write(line)
    with open(os.path.join(quarantine_dir, "report.json"),
              "w", encoding="utf-8") as fh:
        json.dump({"repair": GUARD_REPAIR_NAME,
                   "signed_through": signed_through,
                   "truncated_to_seq": cutoff,
                   "dropped_seqs": [e["seq"] for e in dropped],
                   "preserved_payloads": preserved_payloads},
                  fh, indent=1)
    # Packed stores: dropped records can still sit in the
    # pending segment, which no manifest attests; left there,
    # the next segment seal would describe a file larger than
    # its manifest (SEGMENT_SIZE_MISMATCH). The evidence copies
    # above were taken first; now rewrite the pending segment
    # with the store's own hand so it holds only kept records.
    # The handle is released WITHOUT close(): the chain stays
    # exactly the truncated prefix.
    pend = os.path.join(seg_dir, PENDING_SEGMENT)
    if dropped and os.path.exists(pend):
        s = Store.open(path, writable=True)
        try:
            s._seg_rewrite_pending(
                drop=frozenset(e["seq"] for e in dropped))
        finally:
            if s._anchor_timer_stop is not None:
                s._anchor_timer_stop.set()
            if s._lock_fd is not None:
                fcntl.flock(s._lock_fd, fcntl.LOCK_UN)
                os.close(s._lock_fd)
                s._lock_fd = None
    after = tail_status(path)
    return {"repair": GUARD_REPAIR_NAME,
            "truncated_to_seq": cutoff,
            "kept_entries": len(kept),
            "dropped_seqs": [e["seq"] for e in dropped],
            "preserved_payloads": preserved_payloads,
            "post_repair_status": after}


# ---------------------------------------------------------------- VBD declarations
# VBD IMPLEMENTATION Stage 2 (Dec 25, 2026): Verification Boundary
# Declarations (profile "vbd", version "0.1-review" — see
# vbd-001/spec/VBD-SPEC-DRAFT.md and the byte-identical profile copy
# at vbd_profile.json beside this module; the production judge is
# vbd.py beside this module — a consumer-side tool this module does
# NOT import: strata.py stays self-contained).
#
# This section is the ONLY VBD code in strata.py: five builders, one
# per result surface, plus the per-type vocabularies carried as
# module-level constants below. The constants deliberately duplicate
# vbd_profile.json: emitted declarations are judged against the
# profile by vbd.py, and drift between these constants and the
# profile is exactly what that judging exists to catch.
#
# EMISSION DISCIPLINE (hard): builders consume ONLY data the surface
# already computed (result fields, locals in scope, records already
# loaded). No new chain walks, no new signature verifications, no
# new file reads. Where a surface genuinely lacks a fact a required
# field needs, the builder returns None (or the hook declines to
# emit) and the surface stays undecorated — never fabricate.
# Known non-emissions, by surface:
#   * verify(): none — every return point carries the facts.
#   * vfc_status: OPEN_FULL / full-verify shapes (no_vfc,
#     vfc_unreadable, vfc_void:*, and the _vfc_establish fallback
#     success) carry no declaration: the checkpoint was not the
#     judge of those opens, and verify()'s declaration covers the
#     full-verify judgment. A checkpoint whose store_id is not in
#     the profile's fingerprint form also stays undecorated: the
#     real store_id minted by _vfc_store_id is a sha256 hex64,
#     while the profile types subject.store_id as a fingerprint
#     (optional prefix + 16 hex). The hand-built review instance
#     placed the SIGNER fingerprint in that slot; copying that
#     would misidentify the store, so the builder gates on the
#     form and returns None instead (finding, Stage 2 report).
#   * audit: run_audit's incomplete-audit record (written on the
#     verify() exception path, directly via _audit_append) carries
#     no declaration: its head/head_seq are None and no honest
#     coverage exists for it.
#   * judge_established: the AUDIT_HOLD and EMPTY_CHAIN refusals
#     carry no declaration: coverage.judged_head / judged_seq are
#     non-nullable hex64/int in the profile and neither shape has
#     a judged head the surface has computed (the hold leg runs
#     before any chain scan; an empty chain has no head).
#   * recover_altered_payload: the "already_genuine" return carries
#     no declaration: its status is not a verdict code in the
#     profile's recovery-outcome vocabulary.
#
# established-judgment leg convention (the profile names NO n/a
# conditions for that type, yet all five checks must appear): for
# early-refusal shapes (AUDIT_STALE, STORE_UNSIGNED, a verify
# failure, BEYOND_SIGNED_COVERAGE) the deciding leg carries the
# reason code as its outcome; legs never reached carry outcome =
# the same blocking reason code, with an observation stating the
# leg was not reached and which leg refused first. Legs reached
# and passed before the deciding leg carry "pass" with their real
# observations. The same convention is used for the VFC rollback
# refusal's catchup-verify leg (never reached when the witness
# leg refuses first).

VBD_VERSION = "0.1-review"
VBD_PROFILE_REF = {"name": "vbd", "version": "0.1-review"}

# strata-chain-verification vocabulary (profile: types.
# strata-chain-verification)
VBD_VERIFY_CHECKS = ("payload-rehash", "link-recompute",
                     "anchor-signature-verify")
VBD_VERIFY_REASONS = ("PAYLOAD_HASH_MISMATCH", "HASH_MISMATCH",
                      "PREV_MISMATCH", "SEGMENT_SIZE_MISMATCH")
_VBD_VERIFY_PAYLOAD_CODES = ("PAYLOAD_HASH_MISMATCH",
                             "PAYLOAD_MISSING")
_VBD_VERIFY_LINK_CODES = ("HASH_MISMATCH", "PREV_MISMATCH",
                          "SEQ_MISMATCH", "UNPARSEABLE_LINE",
                          "BATCH_UNTERMINATED", "BATCH_COUNT_ORPHAN",
                          "BATCH_COUNT_MISMATCH")
_VBD_VERIFY_ANCHOR_CODES = ("ANCHOR_SIGNATURE_INVALID",
                            "ANCHOR_SIGNER_MISMATCH",
                            "ANCHOR_COVERS_MISMATCH",
                            "ANCHOR_HEAD_MISMATCH", "SIGNER_MISSING")

# vfc-checkpoint-open vocabulary
VBD_VFC_CHECKS = ("checkpoint-signature-verify",
                  "frontier-spot-check", "anchor-spot-check",
                  "catchup-verify", "witness-descent")
VBD_VFC_REASONS = ("VFC_ROLLBACK_DETECTED", "FRONTIER_VOID",
                   "UNVERIFIED_TAIL")

# audit-result vocabulary
VBD_AUDIT_CHECKS = ("full-chain-verify", "hold-evaluation")
VBD_AUDIT_REASONS = VBD_VERIFY_REASONS

# established-judgment vocabulary
VBD_ESTABLISHED_CHECKS = ("hold-check", "audit-coverage-check",
                          "freshness-check", "chain-verify-now",
                          "coverage-check")
VBD_ESTABLISHED_REASONS = ("AUDIT_FRESH", "AUDIT_STALE",
                           "AUDIT_HOLD", "EMPTY_CHAIN",
                           "STORE_UNSIGNED",
                           "BEYOND_SIGNED_COVERAGE",
                           "PAYLOAD_HASH_MISMATCH", "HASH_MISMATCH",
                           "PREV_MISMATCH")

# recovery-outcome vocabulary
VBD_RECOVERY_CHECKS = ("digest-comparison", "reaudit")

def _vbd_fingerprint_form(value):
    """The profile's fingerprint form, checked without a regex
    import this module does not otherwise carry: an optional
    namespace prefix ending in ':', then exactly 16 lowercase
    hex characters."""
    if not isinstance(value, str):
        return False
    tail = value.rsplit(":", 1)[-1]
    return len(tail) == 16 and all(
        c in "0123456789abcdef" for c in tail)


def _vbd_envelope(result_type, subject, verdict, demonstrated,
                  assumed, excluded, unknown, coverage):
    return {"vbd": VBD_VERSION, "result_type": result_type,
            "subject": subject, "verdict": verdict,
            "issued_at": time.time(),
            "demonstrated": demonstrated, "assumed": assumed,
            "excluded": excluded, "unknown": unknown,
            "coverage": coverage,
            "profile": dict(VBD_PROFILE_REF)}


def _vbd_check(check, domain, outcome, observation,
               interpretation=None, assumes=()):
    return {"check": check, "domain": domain, "outcome": outcome,
            "observation": observation,
            "interpretation": interpretation,
            "assumes": list(assumes)}


def _vbd_verify_declaration(store_ref, result):
    """Declaration over a verify() result dict, built only from
    the result's own fields. The profile's demonstrated registry
    (payload rehash, link recompute, anchor signature) is a subset
    of what verify() internally checks; the declaration fences
    exactly those three, in the profile's terms."""
    errors = result.get("errors") or []
    codes = [e.get("code") for e in errors]
    valid = bool(result.get("valid"))
    reason = None
    if not valid:
        for c in codes:
            if c in VBD_VERIFY_REASONS:
                reason = c
                break
    payload_bad = [c for c in codes
                   if c in _VBD_VERIFY_PAYLOAD_CODES]
    link_bad = [c for c in codes if c in _VBD_VERIFY_LINK_CODES]
    anchor_bad = [c for c in codes
                  if c in _VBD_VERIFY_ANCHOR_CODES]
    anchors = result.get("anchors") or 0
    if anchors > 0:
        signed_cov = result.get("signed_through")
        anchor_check = _vbd_check(
            "anchor-signature-verify", "anchor-coverage",
            "fail" if anchor_bad else "pass",
            {"signed_through": signed_cov, "anchors": anchors},
            "entries through seq %s are inside signed coverage "
            "under the store signer's key" % signed_cov
            if not anchor_bad else None,
            ["a-format"] if not anchor_bad else ())
    else:
        # No anchor exists to verify: signed coverage is declared
        # as null (the profile's int|null), which is exactly the
        # condition under which the profile permits this check
        # to be n/a.
        signed_cov = None
        anchor_check = _vbd_check(
            "anchor-signature-verify", "anchor-coverage", "n/a",
            {"signed_through": None, "anchors": 0})
    demonstrated = [
        _vbd_check("payload-rehash", "payload-integrity",
                   "fail" if payload_bad else "pass",
                   {"entries": result.get("entries"),
                    "mismatches": codes.count(
                        "PAYLOAD_HASH_MISMATCH"),
                    "missing": codes.count("PAYLOAD_MISSING")}),
        _vbd_check("link-recompute", "chain-linkage",
                   "fail" if link_bad else "pass",
                   {"breaks": len(link_bad)}),
        anchor_check]
    return _vbd_envelope(
        "strata-chain-verification",
        {"store_ref": store_ref, "signer": result.get("signer")},
        {"code": "VALID" if valid else "INVALID",
         "reason": reason},
        demonstrated,
        [{"id": "a-format", "kind": "profile-convention",
          "statement": "the store format conventions (canonical "
                       "entry form, hash and signature "
                       "construction) of the producing STRATA "
                       "version"}],
        [{"domain": "establishment",
          "scope": "any establishment-grade judgment over this "
                   "chain; VALID is not ESTABLISHED"},
         {"domain": "semantic-truth",
          "scope": "the truth of any payload's content"}],
        [],
        {"entries_verified": result.get("entries"),
         "head_hash": result.get("head"),
         "head_seq": result.get("entries"),
         "signed_through": signed_cov})


def _vbd_vfc_declaration(store_ref, body, local_wit, remote,
                         caught_up_to, verdict, catchup):
    """Declaration over a VFC checkpoint open (or rollback
    refusal), built only from the VFC body the open validated,
    the witness facts the open computed, and the catch-up outcome.
    Returns None when subject.store_id is not in the profile's
    fingerprint form (see the section header: the real store_id
    is a sha256 hex64) — no declaration is emitted then.
    catchup is "pass", "fail", or "not_reached" (rollback refusal:
    the witness leg refused before catch-up ran)."""
    sid = body.get("store_id")
    if not _vbd_fingerprint_form(sid):
        return None
    code, reason = verdict
    frontier = body["frontier_seq"]
    remote = remote if isinstance(remote, dict) else {}
    remote_status = remote.get("status")
    remote_tip = remote.get("vfc_counter") \
        if remote_status == "witnessed" else None
    local_tip = local_wit["vfc_counter"] if local_wit else None
    witness_present = bool(local_wit) or remote_tip is not None
    witness_tip_counter = local_tip if local_tip is not None \
        else remote_tip
    lo = frontier + 1
    hi = caught_up_to if caught_up_to is not None else frontier
    catchup_range = [lo, hi] if hi >= lo else [hi, hi]
    if code == "REFUSED":
        descent = _vbd_check(
            "witness-descent", "rollback-with-witness",
            "VFC_ROLLBACK_DETECTED",
            {"descended": False,
             "local_present": bool(local_wit),
             "local_tip_counter": local_tip,
             "remote_status": remote_status,
             "remote_tip_counter": remote_tip,
             "presented_counter": body["vfc_counter"]})
        catchup_check = _vbd_check(
            "catchup-verify", "catchup-integrity",
            "VFC_ROLLBACK_DETECTED",
            {"not_reached": True, "blocked_by":
             "VFC_ROLLBACK_DETECTED",
             "first_refusal_leg": "witness-descent"})
    elif witness_present:
        descent = _vbd_check(
            "witness-descent", "rollback-with-witness", "pass",
            {"descended": True,
             "local_present": bool(local_wit),
             "local_tip_counter": local_tip,
             "remote_status": remote_status,
             "remote_tip_counter": remote_tip})
    else:
        descent = _vbd_check(
            "witness-descent", "rollback-with-witness", "n/a",
            {"descended": None, "local_present": False,
             "remote_status": remote_status,
             "remote_tip_counter": None})
    if catchup == "pass":
        catchup_check = _vbd_check(
            "catchup-verify", "catchup-integrity", "pass",
            {"range": catchup_range, "errors": 0})
    elif catchup == "fail":
        catchup_check = _vbd_check(
            "catchup-verify", "catchup-integrity", "fail",
            {"range": catchup_range, "errors": 1})
    demonstrated = [
        _vbd_check("checkpoint-signature-verify",
                   "frontier-validity", "pass",
                   {"signer": body.get("signer"), "valid": True},
                   "the checkpoint is the store signer's "
                   "attestation over the frontier it names",
                   ["a-custody"]),
        _vbd_check("frontier-spot-check", "frontier-validity",
                   "pass",
                   {"frontier_entry_hash_matches": True}),
        _vbd_check("anchor-spot-check", "frontier-validity",
                   "pass", {"anchor_matches": True}),
        catchup_check, descent]
    residual = ("how much history a rollback that also replaces "
                "the witness record(s) could silently remove; "
                "measured residual at this open: %d entr(ies) past "
                "the frontier (seq %d..%d) are covered by catch-up "
                "verification but by no witness tip"
                % (max(0, hi - frontier), frontier, hi))
    if local_tip is not None:
        residual += ("; the local witness tip stands at "
                     "checkpoint counter %d against the presented "
                     "counter %d"
                     % (local_tip, body["vfc_counter"]))
    if remote.get("lagging_by"):
        residual += ("; the remote witness lags the presented "
                     "tip by %d checkpoint(s)"
                     % remote["lagging_by"])
    if remote.get("last_witnessed_counter") is not None:
        residual += ("; the remote witness was last known to "
                     "hold counter %s"
                     % remote["last_witnessed_counter"])
    placement = ("where the witness record(s) live and who "
                 "controls those places: the local witness is a "
                 "same-disk sibling file beside the store "
                 "(present: %s); the remote witness state at this "
                 "open is %r"
                 % (bool(local_wit), remote_status))
    return _vbd_envelope(
        "vfc-checkpoint-open",
        {"store_ref": store_ref, "store_id": sid},
        {"code": code, "reason": reason},
        demonstrated,
        [{"id": "a-custody", "kind": "custody",
          "statement": "the store signer's key is held by the "
                       "store's operator under the assumed "
                       "custody model"},
         {"id": "a-witness", "kind": "record-integrity",
          "statement": "the witness tip record(s) reflected in "
                       "this declaration (local sibling file "
                       "present: %s; remote witness state: %r) "
                       "are the tips those witnesses last wrote; "
                       "their integrity is assumed, not "
                       "established by this open"
                       % (bool(local_wit), remote_status)}],
        [{"domain": "deep-prefix-payload-verification",
          "scope": "payloads of entries at or below the frontier "
                   "(seq <= %d) are not re-hashed at this open; "
                   "a payload-only edit there is the audit's "
                   "catch, not the open's" % frontier}],
        [{"domain": "unwitnessed-rollback-residual",
          "question": residual, "status": "unobservable"},
         {"domain": "witness-placement",
          "question": placement, "status": "undecided"}],
        {"frontier_seq": frontier,
         "frontier_hash": body["frontier_entry_hash"],
         "vfc_counter": body["vfc_counter"],
         "anchor_hash": body["coverage_anchor_hash"],
         "spill_digest": body["spill_digest"],
         "witness_present": witness_present,
         "witness_tip_counter": witness_tip_counter,
         "catchup_range": catchup_range})


def _vbd_audit_declaration(rec):
    """Declaration over an audit-of-record record, built only
    from the record's own fields. The record carries it natively
    (the coordination decision, VBD-001-REVIEW §8): record_audit
    builds it into the record dict before the record is written,
    and run_audit returns that same record, declaration included.
    The record-integrity assumption states the carrier fact the
    profile requires be said: the audit record is an unsigned
    sibling file."""
    codes = [e.get("code") for e in rec.get("errors") or []]
    valid = bool(rec.get("valid"))
    reason = None
    if not valid:
        for c in codes:
            if c in VBD_AUDIT_REASONS:
                reason = c
                break
    return _vbd_envelope(
        "audit-result",
        {"store_ref": rec["store"],
         "signer": rec.get("signer")},
        {"code": "VALID" if valid else "INVALID",
         "reason": reason},
        [_vbd_check("full-chain-verify",
                    "full-chain-integrity-at-audit",
                    "pass" if valid else "fail",
                    {"valid": valid,
                     "entries": rec.get("entries"),
                     "errors": codes}),
         _vbd_check("hold-evaluation", "hold-state", "pass",
                    {"hold_set": bool(rec.get("hold_set"))})],
        [{"id": "a-record", "kind": "record-integrity",
          "statement": "the audit record is an unsigned sibling "
                       "file beside the store, written through "
                       "the module; judgments resting on it "
                       "inherit its integrity, which no signature "
                       "backs"}],
        [{"domain": "history-after-audited-head",
          "scope": "entries after seq %s and any state after the "
                   "audit's completion time" % rec.get("head_seq")},
         {"domain": "semantic-truth",
          "scope": "the truth of any audited payload"}],
        [],
        {"audit_id": "%s:%s:%d" % (rec.get("signer") or "unsigned",
                                   rec.get("head_seq"),
                                   int(rec["ts"])),
         "head_seq": rec.get("head_seq"),
         "head_hash": rec.get("head"),
         "audited_through": rec.get("audited_through"),
         "signed_through": rec.get("signed_through"),
         "completed_at": rec["ts"],
         "source": rec.get("source") or "unspecified",
         "hold_set": bool(rec.get("hold_set")),
         "error_codes": codes})


def _vbd_established_declaration(out, max_age):
    """Declaration over a judge_established() result, built from
    the out dict alone (which already carries the loaded audit
    record's facts and the hold outcome's effects). Leg
    convention: see the section header. AUDIT_HOLD and
    EMPTY_CHAIN never reach this builder — they carry no
    declaration (no judged head exists to fence)."""
    reason = out.get("reason")
    established = out.get("verdict") == "ESTABLISHED"
    audit = out.get("audit") or {}
    has_audit = bool(audit)
    age = out.get("audit_age_seconds")
    if established:
        deciding = None
    elif reason == "AUDIT_STALE" and not has_audit:
        deciding = "audit-coverage-check"
    elif reason == "AUDIT_STALE":
        deciding = "freshness-check"
    elif reason == "BEYOND_SIGNED_COVERAGE":
        deciding = "coverage-check"
    else:
        deciding = "chain-verify-now"
    order = list(VBD_ESTABLISHED_CHECKS)
    didx = order.index(deciding) if deciding else len(order)

    def unreached(name):
        return _vbd_check(
            name, "audit-freshness"
            if name in ("audit-coverage-check", "freshness-check")
            else "coverage-at-judged-head", reason,
            {"not_reached": True, "blocked_by": reason,
             "first_refusal_leg": deciding})

    legs = {}
    legs["hold-check"] = _vbd_check(
        "hold-check", "hold-state", "pass", {"held": False})
    if deciding == "audit-coverage-check":
        legs["audit-coverage-check"] = _vbd_check(
            "audit-coverage-check", "audit-freshness",
            "AUDIT_STALE",
            {"audit_head_seq": None, "head_matches": False,
             "judged_seq": out.get("judged_seq")})
    elif didx > 1 or deciding is None:
        legs["audit-coverage-check"] = _vbd_check(
            "audit-coverage-check", "audit-freshness", "pass",
            {"audit_head_seq": audit.get("head_seq"),
             "head_matches": True,
             "judged_seq": out.get("judged_seq")})
    else:
        legs["audit-coverage-check"] = unreached(
            "audit-coverage-check")
    if deciding == "freshness-check":
        legs["freshness-check"] = _vbd_check(
            "freshness-check", "audit-freshness", "AUDIT_STALE",
            {"age_seconds": age, "bound_seconds": max_age})
    elif didx > 2 or deciding is None:
        legs["freshness-check"] = _vbd_check(
            "freshness-check", "audit-freshness", "pass",
            {"age_seconds": age, "bound_seconds": max_age},
            "the covering audit is fresh at the time this "
            "judgment is issued", ["a-ts"])
    else:
        legs["freshness-check"] = unreached("freshness-check")
    if deciding == "chain-verify-now":
        if reason == "STORE_UNSIGNED":
            obs = {"store_signed": False, "verify_run": False}
        else:
            obs = {"valid": False,
                   "errors": [e.get("code") for e in
                              out.get("verify_errors") or []]}
        legs["chain-verify-now"] = _vbd_check(
            "chain-verify-now", "coverage-at-judged-head",
            reason, obs)
    elif didx > 3 or deciding is None:
        legs["chain-verify-now"] = _vbd_check(
            "chain-verify-now", "coverage-at-judged-head", "pass",
            {"valid": True})
    else:
        legs["chain-verify-now"] = unreached("chain-verify-now")
    if deciding == "coverage-check":
        legs["coverage-check"] = _vbd_check(
            "coverage-check", "coverage-at-judged-head",
            "BEYOND_SIGNED_COVERAGE",
            {"judged_seq": out.get("judged_seq"),
             "signed_through": out.get("signed_through")})
    elif deciding is None:
        legs["coverage-check"] = _vbd_check(
            "coverage-check", "coverage-at-judged-head", "pass",
            {"judged_seq": out.get("judged_seq"),
             "signed_through": out.get("signed_through")})
    else:
        legs["coverage-check"] = unreached("coverage-check")
    decl_reason = None
    if established:
        decl_reason = "AUDIT_FRESH"
    elif reason in VBD_ESTABLISHED_REASONS:
        decl_reason = reason
    return _vbd_envelope(
        "established-judgment",
        {"store_ref": out.get("store"),
         "signer": out.get("signer")},
        {"code": "ESTABLISHED" if established
         else "NOT_ESTABLISHED", "reason": decl_reason},
        [legs[name] for name in order],
        [{"id": "a-record", "kind": "record-integrity",
          "statement": "the audit record is an unsigned sibling "
                       "file beside the store, written through "
                       "the module; this judgment rests on it "
                       "and inherits its integrity, which no "
                       "signature backs"},
         {"id": "a-ts", "kind": "declared-value",
          "statement": "the audit's recorded completion time is "
                       "a declared value; freshness arithmetic "
                       "consumes it as declared, and ordering — "
                       "not wall-clock truth — is what the chain "
                       "establishes"}],
        [{"domain": "history-after-audited-head",
          "scope": "anything after the audited head at seq %s"
                   % (audit.get("head_seq")
                      if has_audit else out.get("judged_seq"))},
         {"domain": "semantic-truth",
          "scope": "the truth of any entry in the judged "
                   "prefix"}],
        [{"domain": "alterations-inside-freshness-window",
          "question": "whether an alteration was made after the "
                      "audit completed and inside the %s-second "
                      "window of reliance" % max_age,
          "status": "unobservable"}],
        {"audit_age_seconds": age,
         "audit_head": audit.get("head") if has_audit else None,
         "audit_head_seq": audit.get("head_seq")
         if has_audit else None,
         "audit_source": audit.get("source")
         if has_audit else None,
         "audit_ts": audit.get("ts") if has_audit else None,
         "freshness_bound_seconds": int(max_age),
         "judged_head": out.get("judged_head"),
         "judged_seq": out.get("judged_seq"),
         "signed_through": out.get("signed_through")})


def _vbd_recovery_declaration(store_ref, signer, seq, code,
                              sealed, candidate_digest,
                              reaudit_valid, source_kind,
                              source_ref, comparisons):
    """Declaration over a recover_altered_payload() outcome,
    built only from the comparison facts and the re-audit result
    the surface already computed. The "already_genuine" return
    never reaches this builder (not a profile verdict code)."""
    if code == "RESTORED":
        demonstrated = [
            _vbd_check("digest-comparison", "digest-equality",
                       "pass",
                       {"candidate_digest": candidate_digest,
                        "match": True, "sealed_digest": sealed}),
            _vbd_check("reaudit", "restoration-integrity",
                       "pass" if reaudit_valid else "fail",
                       {"valid": bool(reaudit_valid)})]
        unknown = []
    else:
        demonstrated = [
            _vbd_check("digest-comparison", "digest-equality",
                       "fail",
                       {"candidates_tested": len(comparisons),
                        "match": False}),
            _vbd_check("reaudit", "restoration-integrity", "n/a",
                       {"skipped": "no restoration was "
                                   "performed"})]
        unknown = [{"domain": "original-content",
                    "question": "the original payload bytes; no "
                                "genuine copy exists in any "
                                "candidate source, and the sealed "
                                "digest cannot reconstruct them",
                    "status": "unobservable"}]
    return _vbd_envelope(
        "recovery-outcome",
        {"store_ref": store_ref, "signer": signer, "seq": seq},
        {"code": code, "reason": None},
        demonstrated, [],
        [{"domain": "source-provenance",
          "scope": "where the candidate bytes came from, who "
                   "controlled the copy that supplied them, or "
                   "how that copy was produced; a digest match "
                   "establishes none of these"}],
        unknown,
        {"sealed_digest": sealed,
         "candidate_digest": candidate_digest,
         "reaudit_valid": reaudit_valid,
         "source_kind": source_kind,
         "source_ref": source_ref})


# ---------------------------------------------------------------- v11: the deep-prefix policy
# The owner's ruling (Dec 24, 2026, DEEP-PREFIX-POLICY-PAPER.md):
# C2 + C4 for cadence, R2 + R4 for response. The VFC (v10) moved
# deep-prefix payload-edit detection from the next write to the
# next audit; this section is the audit's machinery — the audit
# of record, the freshness bound at the judgment layer, the
# hold a fired audit sets, and recovery by digest. Standing
# caveats, in force throughout: VALID != ESTABLISHED; a hash
# proves alteration, it does not recover content; a failed or
# incomplete audit never refreshes the freshness clock.

RECOVERY_PROVENANCE_NOTE = (
    "The digest comparison establishes that the restored "
    "bytes are the bytes the sealed payload_hash attests. It "
    "does not establish where the bytes came from, who "
    "controlled the supplying copy, or that the copy's "
    "provenance is genuine; the source is recorded as the "
    "place the bytes were taken from, not as a verified "
    "origin.")


def audit_record_path(path):
    """The store's audit record: a sibling append-only file,
    on the VFC witness's pattern — beside the store directory,
    never inside it, so the store's own contents stay exactly
    what the chain attests."""
    ap = os.path.abspath(path)
    return os.path.join(
        os.path.dirname(ap),
        os.path.basename(ap) + AUDIT_FILE_SUFFIX)


def _audit_append(path, record):
    p = audit_record_path(path)
    with open(p, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, sort_keys=True) + "\n")
        f.flush()
        os.fsync(f.fileno())
    _fsync_dir(os.path.dirname(p) or ".")
    return record


def read_audit_record(path):
    """Every record in the store's audit record, in order:
    audits, holds, lifts, recoveries, loss declarations. An
    absent file is an empty record — no audits, no holds."""
    p = audit_record_path(path)
    if not os.path.exists(p):
        return []
    out = []
    with open(p, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def audit_hold_status(path):
    """The store's R2 hold state, derived from the audit
    record alone: held from the audit that fired until the
    owner's lift_audit_hold, and not a moment longer or
    shorter. Carries the firing audit's result — the affected
    seqs and the errors — so any reader can identify what is
    held and why, without asking anyone."""
    held = None
    for r in read_audit_record(path):
        if r.get("kind") == "hold":
            held = r
        elif r.get("kind") == "hold_lifted":
            held = None
    if held is None:
        return {"held": False}
    return {"held": True, "since": held["ts"],
            "audit_ts": held["audit_ts"],
            "store": held["store"],
            "signer": held.get("signer"),
            "mismatch_seqs": held.get("mismatch_seqs", []),
            "errors": held.get("errors", []),
            "reason": "PAYLOAD_HASH_MISMATCH"}


def _audit_alert(alert_dir, hold):
    """Raise the finding through the existing alert channel:
    an ALERT-<timestamp> file, in the shadow acts' style."""
    os.makedirs(alert_dir, exist_ok=True)
    ts = hold["ts"]
    name = time.strftime("ALERT-%Y%m%d-%H%M%S",
                         time.localtime(ts))
    with open(os.path.join(alert_dir, name), "w") as f:
        f.write("STRATA AUDIT — PAYLOAD_HASH_MISMATCH at %s:\n"
                % time.strftime("%Y-%m-%d %H:%M:%S",
                                time.localtime(ts)))
        f.write("store %s (signer %s) is HELD under the "
                "deep-prefix policy (R2): its writes refuse "
                "and it issues no ESTABLISHED judgments until "
                "the owner lifts the hold (lift_audit_hold). "
                "Other stores are unaffected.\n"
                % (hold["store"], hold.get("signer")))
        for e in hold.get("errors", []):
            f.write("- %s at seq %s: %s\n"
                    % (e.get("code"), e.get("seq"),
                       e.get("message")))


def record_audit(path, verdict, source=None, alert_dir=None,
                 now=None):
    """Record a completed full audit — a verify() verdict over
    the store exactly as it lies — in the store's audit
    record: the C2 audit of record. The record carries the
    store's identity, the head the audit covered, the
    completion time, and the result; only a record with
    valid=True can ever refresh the C4 freshness clock.

    The R2 response lives here: a verdict carrying
    PAYLOAD_HASH_MISMATCH sets the hold (a hold record beside
    the audit record) and raises the alert. Recording an
    audit is all this does — it opens no store for writing
    and mutates nothing the chain attests."""
    ts = time.time() if now is None else now
    entries = _scan_chain(os.path.join(path, CHAIN_FILE)).entries
    head_seq = entries[-1]["seq"] if entries else 0
    head = entries[-1]["hash"] if entries else GENESIS
    errors = [{"seq": e.get("seq"), "code": e.get("code"),
               "message": e.get("message")}
              for e in verdict.get("errors", [])]
    mism = [e["seq"] for e in errors
            if e["code"] == "PAYLOAD_HASH_MISMATCH"]
    rec = {"kind": "audit", "store": os.path.abspath(path),
           "signer": verdict.get("signer"), "ts": ts,
           "source": source, "valid": bool(verdict.get("valid")),
           "incomplete": False,
           "entries": verdict.get("entries"),
           "head_seq": head_seq, "head": head,
           "audited_through": head_seq,
           "signed_through": verdict.get("signed_through"),
           "errors": errors, "hold_set": bool(mism)}
    # VBD: the record carries its declaration NATIVELY (the
    # coordination decision, VBD-001-REVIEW §8) — built into the
    # record before it is written, so the file and the returned
    # record hold the same object. hold_set is therefore settled
    # above, from the same errors, before the append: previously
    # the written line carried hold_set=False and only the
    # returned record was corrected to True after the hold was
    # appended; the written record now matches the returned one.
    rec["declaration"] = _vbd_audit_declaration(rec)
    _audit_append(path, rec)
    if mism:
        hold = {"kind": "hold", "store": rec["store"],
                "signer": rec["signer"], "ts": ts,
                "audit_ts": ts, "mismatch_seqs": mism,
                "errors": errors,
                "reason": "PAYLOAD_HASH_MISMATCH"}
        _audit_append(path, hold)
        rec["hold_set"] = True
        _audit_alert(
            alert_dir if alert_dir is not None
            else os.path.dirname(os.path.abspath(path)), hold)
    return rec


def run_audit(path, source=None, alert_dir=None, now=None):
    """Perform a full audit of the store as it lies on disk
    (verify()) and record it as the audit of record. An audit
    that cannot complete is recorded as incomplete — and an
    incomplete audit never refreshes the freshness clock —
    and the failure re-raises."""
    s = Store.open(path, writable=False)
    try:
        verdict = s.verify()
    except Exception as e:
        _audit_append(path, {
            "kind": "audit", "store": os.path.abspath(path),
            "signer": s.signer,
            "ts": time.time() if now is None else now,
            "source": source, "valid": False,
            "incomplete": True, "error": repr(e),
            "entries": None, "head_seq": None, "head": None,
            "audited_through": None, "signed_through": None,
            "errors": [], "hold_set": False})
        raise
    finally:
        s.close()
    return record_audit(path, verdict, source=source,
                        alert_dir=alert_dir, now=now)


def lift_audit_hold(path, note=None, now=None):
    """The named operator action that lifts an R2 hold — the
    owner's review, made an act on the record. Nothing else
    lifts a hold: not a clean audit, not a recovery, not
    time. Refuses by name when no hold stands."""
    st = audit_hold_status(path)
    if not st["held"]:
        raise Fault("NO_AUDIT_HOLD",
                    "store at %s is not under an audit hold"
                    % path)
    rec = {"kind": "hold_lifted",
           "store": os.path.abspath(path),
           "ts": time.time() if now is None else now,
           "held_since": st["since"],
           "mismatch_seqs": st["mismatch_seqs"],
           "note": note}
    _audit_append(path, rec)
    return rec


def judge_established(path, upto_seq=None,
                      max_age=AUDIT_MAX_AGE_SECONDS, now=None):
    """The judgment layer's establishment gate: C4's freshness
    bound and R2's hold boundary, in one act. Issues an
    ESTABLISHED-grade judgment over the store's prefix ending
    at upto_seq (default: the head as it lies) only when every
    leg holds:

      * the store is not under an audit hold (a held store
        issues no establishment judgments);
      * a successful full audit of record covers THE HEAD
        BEING JUDGED — its recorded head is present in the
        chain as it lies, at or beyond the judged seq, with
        the hash the audit recorded (an audit of an older
        head establishes nothing for a newer one) — and it
        completed within max_age of the moment of judgment
        (freshness is checked at issue time; a failed or
        incomplete audit never refreshes the clock);
      * the chain verifies whole, now;
      * the store is signed and the judged prefix lies
        inside signed coverage.

    Every failure downgrades by name; a merely VALID chain
    never establishes. Ordinary reads and writes are
    untouched by this act."""
    ts_now = time.time() if now is None else now
    out = {"store": os.path.abspath(path),
           "verdict": "NOT_ESTABLISHED", "reason": None,
           "detail": None, "judged_seq": None,
           "judged_head": None, "signer": None,
           "audit": None, "audit_age_seconds": None,
           "signed_through": None}
    hold = audit_hold_status(path)
    if hold["held"]:
        out["reason"] = "AUDIT_HOLD"
        out["detail"] = ("the store is held under R2 since "
                         "%s; a held store issues no "
                         "ESTABLISHED judgments"
                         % time.strftime(
                             "%Y-%m-%d %H:%M:%S",
                             time.localtime(hold["since"])))
        out["hold"] = hold
        return out
    entries = _scan_chain(
        os.path.join(path, CHAIN_FILE)).entries
    if not entries:
        out["reason"] = "EMPTY_CHAIN"
        out["detail"] = "the store holds no entries to judge"
        return out
    by_seq = {e["seq"]: e for e in entries}
    judged_seq = entries[-1]["seq"] if upto_seq is None \
        else upto_seq
    judged = by_seq.get(judged_seq)
    if judged is None:
        raise Fault("JUDGED_SEQ_BEYOND_HEAD",
                    "seq %r is not in the chain at %s"
                    % (upto_seq, path))
    out["judged_seq"] = judged_seq
    out["judged_head"] = judged["hash"]
    best = None
    for r in read_audit_record(path):
        if r.get("kind") != "audit" or not r.get("valid") \
                or r.get("incomplete"):
            continue
        a_seq = r.get("audited_through")
        if a_seq is None or a_seq < judged_seq:
            continue
        anc = by_seq.get(a_seq)
        if anc is None or anc["hash"] != r.get("head"):
            continue
        if best is None or r["ts"] >= best["ts"]:
            best = r
    if best is None:
        out["reason"] = "AUDIT_STALE"
        out["detail"] = ("no successful audit of record "
                         "covers the head being judged "
                         "(seq %d)" % judged_seq)
        out["declaration"] = _vbd_established_declaration(
            out, max_age)
        return out
    age = ts_now - best["ts"]
    out["audit"] = {"ts": best["ts"],
                    "head_seq": best["head_seq"],
                    "head": best["head"],
                    "source": best.get("source")}
    out["audit_age_seconds"] = age
    if age > max_age:
        out["reason"] = "AUDIT_STALE"
        out["detail"] = ("the covering audit of record "
                         "completed %.0f seconds ago, beyond "
                         "the %.0f-second freshness bound"
                         % (age, max_age))
        out["declaration"] = _vbd_established_declaration(
            out, max_age)
        return out
    s = Store.open(path, writable=False)
    try:
        out["signer"] = s.signer
        if s.signer is None:
            out["reason"] = "STORE_UNSIGNED"
            out["detail"] = ("an unsigned store attests "
                             "nothing; there is no coverage "
                             "to establish over")
            out["declaration"] = _vbd_established_declaration(
                out, max_age)
            return out
        v = s.verify()
        out["signed_through"] = v["signed_through"]
        if not v["valid"]:
            out["reason"] = (v["errors"][0]["code"]
                             if v["errors"]
                             else "VERIFY_FAILED")
            out["detail"] = ("the chain does not verify "
                             "whole, now")
            out["verify_errors"] = v["errors"]
            out["declaration"] = _vbd_established_declaration(
                out, max_age)
            return out
        # Coverage is judged over content: an anchor attests
        # the entries before it and is not itself attested
        # content, so the judged prefix's coverage line is
        # its last non-anchor entry (the same line
        # tail_status draws).
        eff = judged_seq
        while eff > 0 and by_seq[eff]["kind"] == "anchor":
            eff -= 1
        if (v["signed_through"] or 0) < eff:
            out["reason"] = "BEYOND_SIGNED_COVERAGE"
            out["detail"] = ("seq %d lies beyond signed "
                             "coverage (signed through %d); "
                             "inside the window, protection "
                             "is refusal-to-establish"
                             % (eff,
                                v["signed_through"] or 0))
            out["declaration"] = _vbd_established_declaration(
                out, max_age)
            return out
    finally:
        s.close()
    out["verdict"] = "ESTABLISHED"
    out["reason"] = "AUDIT_FRESH"
    out["detail"] = ("a successful audit of record covers "
                     "the judged head and completed %.0f "
                     "seconds ago; the chain verifies whole "
                     "and the prefix lies inside signed "
                     "coverage" % age)
    out["declaration"] = _vbd_established_declaration(
        out, max_age)
    return out


def _candidate_bytes(path, source, seq, payload_hash):
    """The bytes one candidate source holds for seq, or
    None. Sources: a store directory (a mirror copy — its
    payload bytes for seq, read from its own disk layout);
    a directory of loose payload files (<dir>/<seq>); a
    single payload file; or the string "cache" — this
    store's own hash-keyed disk cache. Whatever the source,
    the bytes are only ever a CANDIDATE: the sealed digest
    in recover_altered_payload is the judge of them."""
    if source == "cache":
        s = Store.open(path, writable=False)
        try:
            return s._dc_get(payload_hash)
        finally:
            s.close()
    if os.path.isdir(source):
        if os.path.exists(os.path.join(source, CHAIN_FILE)):
            cs = Store.open(source, writable=False)
            try:
                return cs._disk_payload_bytes(seq)
            finally:
                cs.close()
        p = os.path.join(source, str(seq))
        if os.path.exists(p):
            with open(p, "rb") as f:
                return f.read()
        return None
    if os.path.isfile(source):
        with open(source, "rb") as f:
            return f.read()
    return None


def _candidate_kind(source):
    if source == "cache":
        return "disk_cache"
    if os.path.isdir(source):
        if os.path.exists(os.path.join(source, CHAIN_FILE)):
            return "store_copy"
        return "payload_dir"
    if os.path.isfile(source):
        return "payload_file"
    return "absent"


def recover_altered_payload(path, seq, sources, now=None):
    """R4 — recovery by digest. For one entry an audit has
    named altered (PAYLOAD_HASH_MISMATCH), search the copies
    on record for bytes that hash to the entry's sealed
    payload_hash. A candidate that hashes to the digest IS
    the original payload — the digest is the attestation,
    and matching it is the proof. The first matching
    candidate is restored to the entry's place on disk and
    the store is re-audited; the recovery — the digest
    comparison performed and the source that supplied the
    bytes — is recorded in the audit record, with the
    provenance caveat in the record's own words (see
    RECOVERY_PROVENANCE_NOTE): the digest establishes WHAT
    the bytes are, never where they came from.

    If no candidate matches, the audit record declares the
    entry ALTERED_UNRECOVERABLE in those terms: the content
    is gone, and the sealed hash stands as its testimony,
    not its backup. Nothing is fabricated, ever.

    The recovery runs only on a quiesced store (it is file
    surgery, like the guard's named repair), and it does NOT
    lift an R2 hold: the hold is the owner's to lift, after
    review of exactly this record. Encrypted stores are
    refused by name: their sealed digest judges plaintext,
    and a byte-level restore cannot be judged by it without
    the master key — a separate act, not this one."""
    ts = time.time() if now is None else now
    lock_path = os.path.join(path, LOCK_FILE)
    if os.path.exists(lock_path):
        fd = os.open(lock_path, os.O_RDWR)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise Fault("STORE_LOCKED",
                            "a writer holds %s; the recovery "
                            "runs only on a quiesced store"
                            % path)
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
    s = Store.open(path, writable=False)
    try:
        if s._encrypted:
            raise Fault(
                "RECOVERY_ENCRYPTED_UNSUPPORTED",
                "store at %s is encrypted; its sealed "
                "payload_hash judges plaintext, and recovery "
                "by digest over disk bytes is not defined "
                "for it" % path)
        entry = None
        for e in s._entries:
            if e["seq"] == seq:
                entry = e
                break
        if entry is None or entry["kind"] not in ("put",
                                                  "append"):
            raise Fault("NO_SUCH_PAYLOAD",
                        "seq %r at %s names no payload entry"
                        % (seq, path))
        sealed = entry["payload_hash"]
        current = s._disk_payload_bytes(seq)
        loc = s._seg_map.get(seq)
        if current is not None and _sha256(current) == sealed:
            return {"status": "already_genuine", "seq": seq,
                    "payload_hash": sealed,
                    "detail": "the bytes on disk already hash "
                              "to the sealed payload_hash; "
                              "nothing to restore"}
        comparisons = []
        restored_from = None
        restored = None
        for source in sources:
            cand = _candidate_bytes(path, source, seq, sealed)
            comp = {"source": source,
                    "source_kind": _candidate_kind(source),
                    "candidate_sha256": (_sha256(cand)
                                          if cand is not None
                                          else None),
                    "sealed_payload_hash": sealed,
                    "match": bool(cand is not None
                                  and _sha256(cand) == sealed)}
            comparisons.append(comp)
            if comp["match"]:
                restored_from = comp
                restored = cand
                break
        if restored is None:
            rec = {"kind": "altered_unrecoverable",
                   "store": os.path.abspath(path),
                   "ts": ts, "seq": seq,
                   "declaration": "ALTERED_UNRECOVERABLE",
                   "payload_hash": sealed,
                   "comparisons": comparisons,
                   "provenance_note": RECOVERY_PROVENANCE_NOTE,
                   "detail": "no copy on record holds bytes "
                             "that hash to the sealed "
                             "payload_hash; the payload's "
                             "content is gone, and the sealed "
                             "hash stands as its testimony, "
                             "not its backup"}
            _audit_append(path, rec)
            return {"status": "ALTERED_UNRECOVERABLE",
                    "seq": seq, "payload_hash": sealed,
                    "comparisons": comparisons,
                    "record": rec,
                    "declaration": _vbd_recovery_declaration(
                        os.path.abspath(path), s.signer, seq,
                        "ALTERED_UNRECOVERABLE", sealed, None,
                        None, None, None, comparisons)}
        if loc is not None:
            fname, off, ln = loc
            if len(restored) != ln:
                raise Fault(
                    "RECOVERY_LENGTH_MISMATCH",
                    "the digest-matching candidate for seq "
                    "%d is %d bytes; the segment record holds "
                    "%d — refusing to write it into the "
                    "segment" % (seq, len(restored), ln))
            fp = os.path.join(s.segment_dir, fname)
            with open(fp, "r+b") as fh:
                fh.seek(off)
                fh.write(restored)
                fh.flush()
                os.fsync(fh.fileno())
        else:
            p = s._payload_path(seq)
            tmp = p + ".recover-tmp"
            with open(tmp, "wb") as fh:
                fh.write(restored)
                fh.flush()
                os.fsync(fh.fileno())
            os.rename(tmp, p)
            _fsync_dir(s.payload_dir)
    finally:
        s.close()
    verdict = tail_status(path)
    rec = {"kind": "recovery",
           "store": os.path.abspath(path), "ts": ts,
           "seq": seq, "restored": True,
           "source": restored_from["source"],
           "source_kind": restored_from["source_kind"],
           "digest_comparison": restored_from,
           "provenance_note": RECOVERY_PROVENANCE_NOTE,
           "reaudit_valid": verdict["valid"],
           "reaudit_errors": verdict["errors"],
           "hold_lifted": False,
           "detail": "the genuine bytes are restored; the "
                     "recovery lifts no hold — the R2 hold "
                     "stands until the owner's "
                     "lift_audit_hold, on review of this "
                     "record"}
    _audit_append(path, rec)
    return {"status": "RESTORED", "seq": seq,
            "payload_hash": sealed,
            "source": restored_from["source"],
            "digest_comparison": restored_from,
            "reaudit_valid": verdict["valid"],
            "record": rec,
            "declaration": _vbd_recovery_declaration(
                os.path.abspath(path), s.signer, seq, "RESTORED",
                sealed, restored_from["candidate_sha256"],
                verdict["valid"], restored_from["source_kind"],
                restored_from["source"], comparisons)}


# ---------------------------------------------------------------- server mode
# ONE process owns the chain and its write lock; many clients submit
# reads and writes over localhost HTTP. Multi-writer safety comes
# from serialization at the owner — every operation takes the same
# lock — never from distributed locking. The server binds loopback
# only, and every request must carry the shared-secret token whose
# file (mode 0600) both sides read. There is no TLS and no other
# auth: this is a box-internal face, not a public one, and it
# refuses to bind anything else.

_LOOPBACK_HOSTS = ("127.0.0.1", "::1", "localhost")


def _load_token(token_file):
    if token_file is None:
        raise Fault("TOKEN_REQUIRED",
                    "serve requires --token-file: the token is the "
                    "only auth this face has, and it is not optional")
    if not os.path.exists(token_file):
        token = secrets.token_hex(32)
        fd = os.open(token_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                     0o600)
        try:
            os.write(fd, (token + "\n").encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
    with open(token_file) as f:
        return f.read().strip()


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _result_for_api(r):
    out = dict(r)
    if isinstance(out.get("left"), dict):
        # v7: a join pair — each side converts by the same rule.
        out["left"] = _result_for_api(out["left"])
        out["right"] = _result_for_api(out["right"]) \
            if out.get("right") is not None else None
    if out.get("value") is not None:
        out["value_b64"] = _b64e(out.pop("value"))
    else:
        out.pop("value", None)
        out["value_b64"] = None
    return out


def _ask_for_api(res):
    """An ask()/read_view() result for the wire: record values
    base64'd, everything else JSON as the library shaped it.
    The plan, the head, and the honesty meta ride unchanged —
    the face may carry the answer, it may not edit it."""
    out = dict(res)
    out["records"] = [_result_for_api(r) for r in res["records"]]
    if "view" in out and isinstance(out["view"], dict):
        out["view"] = dict(out["view"])
    return out


def create_server(path, host="127.0.0.1", port=8797, token_file=None,
                  **store_kw):
    """Build (but do not start) the owner server for a store.
    Returns (httpd, store, token). The store is opened writable:
    if another writer — including another server — already holds
    it, the open refuses by name (STORE_LOCKED) before anything
    is served."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import urlparse, parse_qs

    if host not in _LOOPBACK_HOSTS:
        raise Fault("BIND_REFUSED",
                    "STRATA serve binds loopback only (got %r); it "
                    "is a box-internal face, not a public one" % host)
    token = _load_token(token_file)
    store = Store.open(path, writable=True, **store_kw)
    op_lock = threading.Lock()

    # v6 item 4 (multi-writer): exactly-once under retries. A
    # write may carry a request_id; the owner executes each
    # request_id AT MOST ONCE and answers a retry with the
    # recorded response. The dedup log is append-only, fsynced
    # BEFORE the response is sent, and reloaded on open — so a
    # retry after a lost response, or after the sequencer itself
    # was killed and restarted, still meets the record of its
    # first execution. The named window: a crash between the
    # chain seal and the dedup append can lose the record of a
    # write that DID commit; a retry then executes again. That
    # window is one fsync wide and is stated here, not hidden —
    # clients that cannot tolerate it must reconcile by key.
    dedup_path = os.path.join(path, "server-dedup.jsonl")
    dedup = {}
    if os.path.exists(dedup_path):
        with open(dedup_path, "rb") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line.decode("utf-8"))
                    dedup[rec["request_id"]] = rec["response"]
                except Exception:
                    continue

    def _dedup(request_id, fn):
        if request_id is None:
            return fn()
        if request_id in dedup:
            out = dict(dedup[request_id])
            out["deduped"] = True
            return out
        out = fn()
        with open(dedup_path, "a", encoding="utf-8") as f:
            f.write(json.dumps({"request_id": request_id,
                                "response": out}) + "\n")
            f.flush()
            os.fsync(f.fileno())
        dedup[request_id] = out
        return out

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def _send(self, code, obj):
            body = json.dumps(obj, default=str).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _authed(self):
            given = self.headers.get("X-Strata-Token") or ""
            return hmac.compare_digest(given, token)

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(n).decode("utf-8")) \
                if n else {}

        def _run(self, fn):
            try:
                with op_lock:
                    out = fn()
                self._send(200, out)
            except Fault as f:
                self._send(400, {"fault": f.code, "message": f.message})
            except Exception as e:
                self._send(500, {"fault": "INTERNAL",
                                 "message": repr(e)})

        def do_GET(self):
            if not self._authed():
                return self._send(401, {"fault": "UNAUTHORIZED",
                                        "message": "bad or missing "
                                                   "token"})
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            if u.path == "/health":
                return self._run(lambda: {"ok": True,
                                          "entries": len(store),
                                          "head": store.head(),
                                          "signer": store.signer})
            if u.path == "/get":
                return self._run(lambda: _result_for_api(
                    store.get(q["key"])))
            if u.path == "/history":
                return self._run(lambda: [
                    _result_for_api(r) for r in store.history(q["key"])])
            if u.path == "/read":
                cnt = q.get("count")
                return self._run(lambda: [
                    _result_for_api(r) for r in store.read_stream(
                        q["stream"], start=int(q.get("start", 0)),
                        count=int(cnt) if cnt else None)])
            if u.path == "/head":
                return self._run(lambda: {"head": store.head(),
                                          "entries": len(store)})
            if u.path == "/verify":
                return self._run(lambda: store.verify())
            if u.path == "/verify-delta":
                return self._run(lambda: store.verify_delta())
            if u.path == "/view":
                return self._run(lambda: _ask_for_api(
                    store.read_view(q["name"])))
            if u.path == "/verify-view":
                return self._run(lambda: store.verify_view(
                    name=q["name"]))
            return self._send(404, {"fault": "NO_ROUTE",
                                    "message": u.path})

        def do_POST(self):
            if not self._authed():
                return self._send(401, {"fault": "UNAUTHORIZED",
                                        "message": "bad or missing "
                                                   "token"})
            u = urlparse(self.path)
            try:
                body = self._body()
            except Exception as e:
                return self._send(400, {"fault": "BAD_JSON",
                                        "message": repr(e)})
            if u.path == "/put":
                return self._run(lambda: _dedup(
                    body.get("request_id"), lambda: store.put(
                        body["key"],
                        base64.b64decode(body["value_b64"]),
                        ttl=body.get("ttl"))))
            if u.path == "/append":
                return self._run(lambda: _dedup(
                    body.get("request_id"), lambda: store.append(
                        body["stream"],
                        base64.b64decode(body["value_b64"]),
                        ttl=body.get("ttl"))))
            if u.path == "/expire":
                return self._run(lambda: _dedup(
                    body.get("request_id"), lambda: store.expire(
                        seq=body.get("seq"), key=body.get("key"))))
            if u.path == "/anchor":
                return self._run(lambda: store.anchor())
            if u.path == "/checkpoint":
                return self._run(lambda: store.checkpoint())
            if u.path == "/ask":
                def _ask():
                    if "sql" in body and "query" in body:
                        raise Fault("BAD_QUERY",
                                    "an ask names 'query' or "
                                    "'sql', not both")
                    if "sql" in body:
                        return _ask_for_api(store.ask_sql(
                            body["sql"],
                            plan=body.get("plan", "auto"),
                            seal=bool(body.get("seal"))))
                    if "query" not in body:
                        raise Fault("BAD_QUERY",
                                    "an ask names 'query' or "
                                    "'sql'")
                    return _ask_for_api(store.ask(
                        body["query"],
                        plan=body.get("plan", "auto"),
                        seal=bool(body.get("seal"))))
                return self._run(_ask)
            if u.path == "/build-view":
                return self._run(lambda: store.build_view(
                    body["name"], body["query"]))
            if u.path == "/verify-query":
                return self._run(lambda:
                                 store.verify_query_receipt(
                                     int(body["seq"])))
            return self._send(404, {"fault": "NO_ROUTE",
                                    "message": u.path})

    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.daemon_threads = True
    return httpd, store, token


def run_server(path, host="127.0.0.1", port=8797, token_file=None,
               **store_kw):
    httpd, store, _token = create_server(path, host, port, token_file,
                                         **store_kw)
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()
        store.close()


class Client:
    """A client of a STRATA owner server. Values travel as bytes;
    results mirror the library's shapes with `value` decoded."""

    def __init__(self, base_url, token=None, token_file=None):
        import urllib.request
        self._request = urllib.request
        if token is None and token_file is not None:
            with open(token_file) as f:
                token = f.read().strip()
        if token is None:
            raise Fault("TOKEN_REQUIRED",
                        "Client needs a token or a token file")
        self.base = base_url.rstrip("/")
        self.token = token

    def _call(self, method, path, body=None):
        data = json.dumps(body).encode("utf-8") if body is not None \
            else None
        req = self._request.Request(self.base + path, data=data,
                                    method=method)
        req.add_header("X-Strata-Token", self.token)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with self._request.urlopen(req) as resp:
                out = json.loads(resp.read().decode("utf-8"))
        except self._request.HTTPError as e:
            out = json.loads(e.read().decode("utf-8"))
            raise Fault(out.get("fault", "HTTP_%d" % e.code),
                        out.get("message", ""))
        if isinstance(out, dict) and out.get("fault"):
            raise Fault(out["fault"], out.get("message", ""))
        return out

    @staticmethod
    def _decode(r):
        out = dict(r)
        vb = out.pop("value_b64", None)
        if isinstance(out.get("left"), dict):
            # v7: a join pair — decode each side by the same
            # rule. A pair has no value of its own: v8's
            # parity gate caught the pair growing a phantom
            # top-level `value: None` here, an edit the face
            # may not make — it is decoded without one now.
            out["left"] = Client._decode(out["left"])
            out["right"] = Client._decode(out["right"]) \
                if out.get("right") is not None else None
            return out
        out["value"] = base64.b64decode(vb) if vb is not None \
            else None
        return out

    def put(self, key, value, ttl=None, request_id=None):
        return self._call("POST", "/put",
                          {"key": key, "value_b64": _b64e(_as_bytes(value)),
                           "ttl": ttl,
                           "request_id": request_id
                           if request_id is not None
                           else secrets.token_hex(16)})

    def append(self, stream, value, ttl=None, request_id=None):
        return self._call("POST", "/append",
                          {"stream": stream,
                           "value_b64": _b64e(_as_bytes(value)),
                           "ttl": ttl,
                           "request_id": request_id
                           if request_id is not None
                           else secrets.token_hex(16)})

    def expire(self, seq=None, key=None, request_id=None):
        return self._call("POST", "/expire",
                          {"seq": seq, "key": key,
                           "request_id": request_id
                           if request_id is not None
                           else secrets.token_hex(16)})

    def anchor(self):
        return self._call("POST", "/anchor", {})

    def checkpoint(self):
        return self._call("POST", "/checkpoint", {})

    def get(self, key):
        from urllib.parse import quote
        return self._decode(self._call("GET", "/get?key="
                                       + quote(key)))

    def history(self, key):
        from urllib.parse import quote
        return [self._decode(r) for r in
                self._call("GET", "/history?key=" + quote(key))]

    def read_stream(self, stream, start=0, count=None):
        from urllib.parse import quote
        path = "/read?stream=%s&start=%d" % (quote(stream), start)
        if count is not None:
            path += "&count=%d" % count
        return [self._decode(r) for r in self._call("GET", path)]

    def head(self):
        return self._call("GET", "/head")

    def verify(self):
        return self._call("GET", "/verify")

    def verify_delta(self):
        return self._call("GET", "/verify-delta")

    def ask(self, query, plan="auto", seal=False):
        out = self._call("POST", "/ask",
                         {"query": query, "plan": plan,
                          "seal": bool(seal)})
        out["records"] = [self._decode(r) for r in out["records"]]
        return out

    def ask_sql(self, sql, plan="auto", seal=False):
        out = self._call("POST", "/ask",
                         {"sql": sql, "plan": plan,
                          "seal": bool(seal)})
        out["records"] = [self._decode(r) for r in out["records"]]
        return out

    def build_view(self, name, query):
        return self._call("POST", "/build-view",
                          {"name": name, "query": query})

    def read_view(self, name):
        from urllib.parse import quote
        out = self._call("GET", "/view?name=" + quote(name))
        out["records"] = [self._decode(r) for r in out["records"]]
        return out

    def verify_view(self, name):
        from urllib.parse import quote
        return self._call("GET", "/verify-view?name=" + quote(name))

    def verify_query_receipt(self, seq):
        return self._call("POST", "/verify-query", {"seq": seq})

    def health(self):
        return self._call("GET", "/health")


# ---------------------------------------------------------------- CLI

def _print_json(obj):
    print(json.dumps(obj, indent=2, sort_keys=True, default=str))


def _result_for_cli(r):
    out = dict(r)
    if isinstance(out.get("left"), dict):
        # v7: a join pair — each side converts by the same rule.
        out["left"] = _result_for_cli(out["left"])
        out["right"] = _result_for_cli(out["right"]) \
            if out.get("right") is not None else None
    if out.get("value") is not None:
        try:
            out["value"] = out["value"].decode("utf-8")
        except UnicodeDecodeError:
            out["value"] = "<%d binary bytes>" % len(r["value"])
    return out


def _ask_for_cli(res):
    """An ask()/read_view() result with record values decoded
    the CLI way (text shown, binary counted)."""
    out = dict(res)
    if "records" in out:
        out["records"] = [_result_for_cli(r) for r in res["records"]]
    return out


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 3
    cmd, path = argv[1], argv[2]
    args = argv[3:]

    def opt(name, default=None):
        if name in args:
            return args[args.index(name) + 1]
        return default

    def flag(name):
        return name in args

    try:
        if cmd == "init":
            sign = False if flag("--no-sign") else None
            with Store.create(path, sign=sign,
                              encrypt=flag("--encrypt"),
                              pack=flag("--pack")):
                pass
            print("created store at %s" % path)
            return 0

        if cmd == "serve":
            port = int(opt("--port", 8797))
            run_server(path, port=port,
                       token_file=opt("--token-file"))
            return 0

        if cmd == "verify":
            store = Store.open(path)
            pk = None
            if opt("--pubkey") is not None:
                pk = bytes.fromhex(opt("--pubkey"))
            if flag("--delta"):
                verdict = store.verify_delta()
                store.close()
                if flag("--json"):
                    _print_json(verdict)
                else:
                    print("entries: %d  head: %s  (delta from "
                          "checkpoint %d)"
                          % (verdict["entries"], verdict["head"],
                             verdict["checkpoint_seq"] or -1))
                    for e in verdict["errors"]:
                        print("ERROR   seq=%s %s: %s"
                              % (e["seq"], e["code"], e["message"]))
                    print("DELTA-VALID" if verdict["valid"]
                          else "DELTA-INVALID")
                return 0 if verdict["valid"] else 2
            anchored = flag("--anchored")
            witnesses = []
            for i, a in enumerate(args):
                if a == "--witness" and i + 1 < len(args):
                    witnesses.append(args[i + 1])
            verdict = store.verify(
                pubkey=pk, anchored=anchored,
                registry_url=opt("--registry"),
                witnesses=witnesses or None)
            store.close()
            if flag("--json"):
                _print_json(verdict)
            else:
                print("entries: %d  head: %s" % (verdict["entries"],
                                                 verdict["head"]))
                print("signing: %s" % verdict["signing_mode"])
                if verdict["signed"]:
                    print("signed: %s  anchors: %d  signed_through: %d"
                          % (verdict["signer"], verdict["anchors"],
                             verdict["signed_through"]))
                for e in verdict["errors"]:
                    print("ERROR   seq=%s %s: %s"
                          % (e["seq"], e["code"], e["message"]))
                for w in verdict["warnings"]:
                    print("warning seq=%s %s: %s"
                          % (w["seq"], w["code"], w["message"]))
                print("VALID" if verdict["valid"] else "INVALID")
                if anchored:
                    print("anchor: %s" % verdict["anchor_status"])
                    print("ANCHORED-VALID"
                          if verdict["anchored_valid"]
                          else "NOT-ANCHORED")
                if witnesses:
                    for w in verdict["witnesses"]:
                        print("witness %s: %s"
                              % (w["witness"], w["status"]))
                    if verdict["witness_disagreement"]:
                        print("WITNESS DISAGREEMENT: %s"
                              % verdict["witness_disagreement"])
                    print("DUAL-VALID" if verdict["dual_valid"]
                          else "NOT-DUAL-VALID")
            ok = verdict["valid"] and (
                not anchored or verdict["anchored_valid"]) and (
                not witnesses or verdict["dual_valid"])
            return 0 if ok else 2

        if cmd == "audit":
            rec = run_audit(path, source="cli",
                            alert_dir=opt("--alert-dir"))
            _print_json(rec)
            return 0 if rec["valid"] else 2

        if cmd == "judge":
            out = judge_established(
                path,
                upto_seq=int(opt("--seq"))
                if opt("--seq") is not None else None,
                max_age=float(opt("--max-age"))
                if opt("--max-age") is not None
                else AUDIT_MAX_AGE_SECONDS)
            _print_json(out)
            return 0 if out["verdict"] == "ESTABLISHED" else 2

        if cmd == "lift-hold":
            _print_json(lift_audit_hold(
                path, note=opt("--note")))
            return 0

        if cmd == "recover":
            out = recover_altered_payload(
                path, int(args[0]), args[1:])
            _print_json(out)
            return 0 if out["status"] in ("RESTORED",
                                          "already_genuine") else 2

        if cmd == "anchor-head":
            store = Store.open(path)
            try:
                _print_json(store.anchor_head(
                    registry_url=opt("--registry")))
            finally:
                store.close()
            return 0

        writable = cmd in ("put", "append", "expire", "sweep",
                           "anchor", "checkpoint", "index",
                           "compact", "view", "pack", "rotate-key") \
            or (cmd == "ask" and flag("--seal"))
        store = Store.open(path, writable=writable)
        try:
            if cmd == "put":
                key = args[0]
                src = opt("--file")
                value = open(src, "rb").read() if src else args[1]
                ttl = opt("--ttl")
                entry = store.put(key, value,
                                  ttl=float(ttl) if ttl else None)
                _print_json(entry)
            elif cmd == "get":
                key = args[0]
                if opt("--as-of") is not None:
                    r = store.get_as_of(key, seq=int(opt("--as-of")))
                elif opt("--at") is not None:
                    r = store.get_as_of(key, ts=float(opt("--at")))
                else:
                    r = store.get(key)
                if flag("--json"):
                    _print_json(_result_for_cli(r))
                elif r["status"] == "ok":
                    sys.stdout.write(r["value"].decode("utf-8",
                                                       "replace"))
                    sys.stdout.write("\n")
                else:
                    print("status: %s" % r["status"])
            elif cmd == "history":
                hist = store.history(args[0])
                if flag("--json"):
                    _print_json([_result_for_cli(h) for h in hist])
                else:
                    for h in hist:
                        e = h["entry"]
                        print("seq %d  ts %.3f  %s  hash %s  %s"
                              % (e["seq"], e["ts"], h["status"],
                                 e["payload_hash"][:12],
                                 "<current>" if h["current"] else ""))
            elif cmd == "append":
                ttl = opt("--ttl")
                entry = store.append(args[0], args[1],
                                     ttl=float(ttl) if ttl else None)
                _print_json(entry)
            elif cmd == "read":
                items = store.read_stream(
                    args[0],
                    start=int(opt("--start", 0)),
                    count=int(opt("--count")) if opt("--count")
                    else None)
                if flag("--json"):
                    _print_json([_result_for_cli(i) for i in items])
                else:
                    for i in items:
                        v = i["value"]
                        print("%d  %s  %s" % (
                            i["position"], i["status"],
                            v.decode("utf-8", "replace")
                            if v is not None else ""))
            elif cmd == "expire":
                if opt("--seq") is not None:
                    entry = store.expire(seq=int(opt("--seq")))
                else:
                    entry = store.expire(key=opt("--key"))
                _print_json(entry)
            elif cmd == "sweep":
                sealed = store.sweep()
                print("sealed %d expiries" % len(sealed))
                for e in sealed:
                    _print_json(e)
            elif cmd == "anchor":
                _print_json(store.anchor())
            elif cmd == "checkpoint":
                _print_json(store.checkpoint())
            elif cmd == "index":
                _print_json(store.build_index(args[0]))
            elif cmd == "lookup":
                _print_json(store.lookup(args[0], args[1]))
            elif cmd == "compact":
                _print_json(store.compact(int(args[0])))
            elif cmd == "pack":
                entry = store.pack_existing()
                _print_json(entry if entry is not None
                            else {"packed": True, "converted": 0})
            elif cmd == "rotate-key":
                raw_new = os.environ.get("STRATA_STORE_KEY_NEW")
                if not raw_new:
                    raise Fault(
                        "ENCRYPTION_KEY_MISSING",
                        "rotate-key needs the NEW master key in "
                        "STRATA_STORE_KEY_NEW (hex, 32 bytes); the "
                        "current key stays in the store's key "
                        "variable")
                _print_json(store.rotate_master_key(
                    bytes.fromhex(raw_new)))
            elif cmd == "ask":
                sql = opt("--sql")
                if sql is not None:
                    res = store.ask_sql(
                        sql, plan=opt("--plan", "auto"),
                        seal=flag("--seal"))
                    _print_json(_ask_for_cli(res))
                else:
                    src = opt("--file")
                    raw = open(src, "rb").read().decode("utf-8") \
                        if src else args[0]
                    res = store.ask(json.loads(raw),
                                    plan=opt("--plan", "auto"),
                                    seal=flag("--seal"))
                    _print_json(_ask_for_cli(res))
            elif cmd == "verify-query":
                verdict = store.verify_query_receipt(int(args[0]))
                _print_json(verdict)
                return 0 if verdict["valid"] else 2
            elif cmd == "view":
                entry = store.build_view(args[0],
                                         json.loads(args[1]))
                _print_json(entry)
            elif cmd == "read-view":
                _print_json(_ask_for_cli(store.read_view(args[0])))
            elif cmd == "verify-view":
                verdict = store.verify_view(name=args[0])
                _print_json(verdict)
                return 0 if verdict["valid"] else 2
            else:
                print("unknown command %r" % cmd)
                return 3
        finally:
            store.close()
        return 0
    except Fault as f:
        print("FAULT %s: %s" % (f.code, f.message))
        return 3


if __name__ == "__main__":
    sys.exit(main(sys.argv))
