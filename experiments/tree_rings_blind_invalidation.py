#!/usr/bin/env python3.13
"""Tree Rings | cross-system blind invalidation, synthetic experiment.

Run: python3.13 tree_rings_blind_invalidation.py

No dependencies, network, real memories, or file databases. Two independent
SQLite :memory: stores; one integration test also uses separate OS processes.
A notice permanently invalidates an already-authorized opaque export handle.
It does not contain the replacement, reason, source provenance, or their hash.

HMAC authenticates a scoped communication channel between trusted adapters;
both endpoints possess the channel key, so this is NOT public-key signing or
nonrepudiation. Local permission administration, initial export provisioning,
the authenticated import adapter, and endpoint/DB integrity are trusted.
"""
import hashlib
import hmac
import json
import multiprocessing as mp
import os
from itertools import product
import re
import secrets
import sqlite3
import sys
import unittest

ISSUER = "synthetic-alpha"
AUDIENCE = "synthetic-beta"
READER = "synthetic-reader"
OTHER = "synthetic-local"
OLD = "fictional-copper"
NEW = "fictional-indigo"
REASON = "fixture-private-reason-A"
SOURCE = "fixture-private-source-A"
UNAVAILABLE = {"status": "unavailable"}
OP = "invalidate/v1"
FIELDS = {"op", "issuer", "audience", "handle", "mac"}
LABEL = re.compile(r"[a-z0-9-]{1,64}\Z")
HANDLE = re.compile(r"[0-9a-f]{32}\Z")
MAC = re.compile(r"[0-9a-f]{64}\Z")
DOMAIN = b"tree-rings:invalidation:v1\x00"


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("ascii")


def unsigned(issuer, audience, handle):
    return {"op": OP, "issuer": issuer,
            "audience": audience, "handle": handle}


def sign(body, key):
    """Authenticated envelope; body must have only control-plane fields."""
    tag = hmac.digest(key, DOMAIN + canonical(body), "sha256").hex()
    return canonical({**body, "mac": tag})


def make_notice(issuer, audience, handle, key):
    return sign(unsigned(issuer, audience, handle), key)


def no_duplicates(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError("duplicate field")
        result[k] = v
    return result


def parse_notice(wire):
    """Reject extensions, malformed or noncanonical envelopes, and oversize."""
    if not isinstance(wire, bytes) or not 1 <= len(wire) <= 512:
        raise ValueError("invalid envelope size")
    try:
        obj = json.loads(wire.decode("ascii"), object_pairs_hook=no_duplicates)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise ValueError("invalid envelope") from exc
    if not isinstance(obj, dict) or set(obj) != FIELDS:
        raise ValueError("invalid envelope fields")
    if any(type(v) is not str for v in obj.values()):
        raise ValueError("invalid field types")
    if (obj["op"] != OP or not LABEL.fullmatch(obj["issuer"])
            or not LABEL.fullmatch(obj["audience"])
            or not HANDLE.fullmatch(obj["handle"])
            or not MAC.fullmatch(obj["mac"])):
        raise ValueError("invalid field format")
    if canonical(obj) != wire:
        raise ValueError("noncanonical envelope")
    return obj


def memory_db(schema):
    db = sqlite3.connect(":memory:")
    db.execute("PRAGMA foreign_keys=ON")
    db.executescript(schema)
    return db


class SourceSystem:
    """Owner-controlled source; private replacement never enters the outbox."""
    def __init__(self, keys):
        self.keys = dict(keys)  # scoped channel keys, not payload keys
        self.db = memory_db("""
            CREATE TABLE records (
                name TEXT PRIMARY KEY, value TEXT,
                reason TEXT, private_provenance TEXT,
                invalidated INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE exports (
                handle TEXT PRIMARY KEY, name TEXT NOT NULL REFERENCES records,
                audience TEXT NOT NULL, signal_allowed INTEGER NOT NULL
                    CHECK(signal_allowed IN (0,1))
            );
            CREATE TABLE outbox (
                handle TEXT PRIMARY KEY REFERENCES exports,
                audience TEXT NOT NULL, wire BLOB NOT NULL
            );
        """)

    def close(self):
        self.db.close()

    def seed(self, name, value):
        with self.db:
            self.db.execute("INSERT INTO records(name,value) VALUES (?,?)",
                            (name, value))

    def export(self, name, audience, handle, *, signal_allowed=True):
        """Trusted initial sharing setup. Each recipient gets a random handle."""
        if not HANDLE.fullmatch(handle) or audience not in self.keys:
            raise ValueError("invalid export binding")
        with self.db:
            row = self.db.execute(
                "SELECT value,invalidated FROM records WHERE name=?",
                (name,)).fetchone()
            if row is None or row[1]:
                raise ValueError("cannot export an invalidated snapshot")
            self.db.execute("INSERT INTO exports VALUES (?,?,?,?)",
                            (handle, name, audience, int(signal_allowed)))
        return row[0]

    def change(self, name, new_value, reason, provenance):
        """Trusted owner action. Change + authorized outbox notices are atomic.

        A correction and semantic revocation (new_value=None) produce the
        same notice. Corrections to an already-invalidated snapshot do not
        generate extra information about subsequent private changes.
        """
        with self.db:
            row = self.db.execute("SELECT invalidated FROM records WHERE name=?",
                                  (name,)).fetchone()
            if row is None:
                raise ValueError("unknown record")
            was_invalidated = row[0]
            self.db.execute("""
                UPDATE records SET value=?,reason=?,private_provenance=?,
                    invalidated=1 WHERE name=?
            """, (new_value, reason, provenance, name))
            if not was_invalidated:
                for handle, audience in self.db.execute("""
                    SELECT handle,audience FROM exports
                    WHERE name=? AND signal_allowed=1
                """, (name,)):
                    notice = make_notice(ISSUER, audience, handle,
                                         self.keys[audience])
                    self.db.execute("INSERT INTO outbox VALUES (?,?,?)",
                                    (handle, audience, notice))

    def notices(self, audience):
        # Retained outbox semantics within this in-memory run:
        # fetching again returns identical authenticated bytes.
        return [r[0] for r in self.db.execute(
            "SELECT wire FROM outbox WHERE audience=? ORDER BY handle",
            (audience,))]


class ReceivingSystem:
    """Separate store and independent local content/notice permissions."""
    def __init__(self, keys, audience=AUDIENCE):
        self.keys = dict(keys)  # issuer -> channel key
        self.audience = audience
        self.db = memory_db("""
            CREATE TABLE binding (
                handle TEXT PRIMARY KEY, issuer TEXT NOT NULL,
                signal_allowed INTEGER NOT NULL CHECK(signal_allowed IN (0,1))
            );
            CREATE TABLE imported (
                handle TEXT PRIMARY KEY REFERENCES binding, value TEXT NOT NULL
            );
            CREATE TABLE local_acl (
                handle TEXT NOT NULL REFERENCES binding, reader TEXT NOT NULL,
                allowed INTEGER NOT NULL CHECK(allowed IN (0,1)),
                PRIMARY KEY(handle,reader)
            );
            CREATE TABLE tombstone (
                handle TEXT PRIMARY KEY REFERENCES binding,
                issuer TEXT NOT NULL
            );
            CREATE TABLE local_memory (
                name TEXT PRIMARY KEY, value TEXT NOT NULL
            );
            CREATE TRIGGER no_tombstone_delete BEFORE DELETE ON tombstone
                BEGIN SELECT RAISE(ABORT,'immutable tombstone'); END;
            CREATE TRIGGER no_tombstone_update BEFORE UPDATE ON tombstone
                BEGIN SELECT RAISE(ABORT,'immutable tombstone'); END;
            CREATE TRIGGER no_import_after_invalidation BEFORE INSERT ON imported
                WHEN EXISTS (SELECT 1 FROM tombstone WHERE handle=NEW.handle)
                BEGIN SELECT RAISE(ABORT,'invalidated export'); END;
        """)

    def close(self):
        self.db.close()

    def bind(self, handle, issuer, *, signal_allowed=True):
        """Trusted local administrator pre-registers an exported handle."""
        if not HANDLE.fullmatch(handle) or issuer not in self.keys:
            raise ValueError("invalid initial binding")
        with self.db:
            self.db.execute("INSERT INTO binding VALUES (?,?,?)",
                            (handle, issuer, int(signal_allowed)))

    def grant_read(self, handle, reader, allowed):
        with self.db:
            self.db.execute("""
                INSERT INTO local_acl VALUES (?,?,?)
                ON CONFLICT(handle,reader) DO UPDATE SET allowed=excluded.allowed
            """, (handle, reader, int(allowed)))

    def import_export(self, handle, issuer, value):
        """Called only by the trusted, separately authorized payload adapter.

        This test does not implement the content-sharing protocol. Notice
        authority does NOT grant permission to call this adapter.
        """
        with self.db:
            binding = self.db.execute(
                "SELECT issuer FROM binding WHERE handle=?", (handle,)).fetchone()
            if binding != (issuer,):
                return False
            if self.db.execute("SELECT 1 FROM tombstone WHERE handle=?",
                               (handle,)).fetchone():
                return False
            prior = self.db.execute("SELECT value FROM imported WHERE handle=?",
                                    (handle,)).fetchone()
            if prior is not None:
                return prior == (value,)
            self.db.execute("INSERT INTO imported VALUES (?,?)", (handle, value))
            return True

    def accept(self, wire):
        """Verify, scope, and invalidate in one local transaction.

        Return a generic boolean to trusted transport; no value/provenance,
        reason-specific errors, or read-grant dependency.
        """
        try:
            msg = parse_notice(wire)
        except ValueError:
            return False
        issuer, handle = msg["issuer"], msg["handle"]
        if msg["audience"] != self.audience or issuer not in self.keys:
            return False
        expected = make_notice(issuer, self.audience, handle, self.keys[issuer])
        if not hmac.compare_digest(wire, expected):
            return False
        with self.db:
            bound = self.db.execute(
                "SELECT issuer,signal_allowed FROM binding WHERE handle=?",
                (handle,)).fetchone()
            if bound != (issuer, 1):
                return False
            self.db.execute("INSERT OR IGNORE INTO tombstone VALUES (?,?)",
                            (handle, issuer))
            # Logical deletion of active imported payload; no physical
            # erasure guarantee for pages, logs, backups or prior disclosures.
            self.db.execute("DELETE FROM imported WHERE handle=?", (handle,))
        return True

    def retrieve(self, handle, reader):
        row = self.db.execute("""
            SELECT i.value FROM imported i JOIN local_acl a
              ON a.handle=i.handle AND a.reader=? AND a.allowed=1
            WHERE i.handle=? AND NOT EXISTS(
                SELECT 1 FROM tombstone t WHERE t.handle=i.handle)
        """, (reader, handle)).fetchone()
        return dict(UNAVAILABLE) if row is None else {
            "status": "available", "value": row[0]}

    def snapshot(self):
        return "\n".join(self.db.iterdump())

    def tombstones(self):
        return self.db.execute("SELECT count(*) FROM tombstone").fetchone()[0]


def make_pair(key, handle, *, source_signal=True, receiver_signal=True,
              import_first=True):
    a = SourceSystem({AUDIENCE: key})
    b = ReceivingSystem({ISSUER: key})
    a.seed("fixture-record", OLD)
    old = a.export("fixture-record", AUDIENCE, handle,
                   signal_allowed=source_signal)
    b.bind(handle, ISSUER, signal_allowed=receiver_signal)
    b.grant_read(handle, READER, True)
    if import_first:
        assert b.import_export(handle, ISSUER, old)
    return a, b


class BlindInvalidationTests(unittest.TestCase):
    def setUp(self):
        self.key = secrets.token_bytes(32)
        self.handle = secrets.token_hex(16)
        self.a, self.b = make_pair(self.key, self.handle)
        self.addCleanup(self.a.close)
        self.addCleanup(self.b.close)

    def change(self, value=NEW, reason=REASON, source=SOURCE):
        self.a.change("fixture-record", value, reason, source)
        return self.a.notices(AUDIENCE)[0]

    def read(self):
        return self.b.retrieve(self.handle, READER)

    def test_01_baseline_old_is_readable(self):
        self.assertEqual(self.read(), {"status": "available", "value": OLD})

    def test_02_delivered_notice_invalidates_without_replacement(self):
        wire = self.change()
        self.assertEqual(self.read()["value"], OLD)  # offline negative control
        self.assertTrue(self.b.accept(wire))
        self.assertEqual(self.read(), UNAVAILABLE)
        self.assertEqual(self.b.tombstones(), 1)
        self.assertEqual(self.b.db.execute("SELECT count(*) FROM imported")
                         .fetchone()[0], 0)

    def test_03_exact_allowlisted_fields_no_private_content(self):
        wire = self.change()
        self.assertEqual(set(parse_notice(wire)), FIELDS)
        self.assertTrue(self.b.accept(wire))
        for marker in (NEW, REASON, SOURCE):
            self.assertNotIn(marker.encode(), wire)
            self.assertNotIn(marker, self.b.snapshot())
            self.assertNotIn(marker, json.dumps(self.read()))

    def test_04_different_corrections_and_reasons_same_wire_and_state(self):
        a2, b2 = make_pair(self.key, self.handle)
        self.addCleanup(a2.close)
        self.addCleanup(b2.close)
        w1 = self.change()
        a2.change("fixture-record", "fictional-other-replacement-longer",
                  "fixture-completely-different-reason", "fixture-other-source")
        w2 = a2.notices(AUDIENCE)[0]
        self.assertEqual(w1, w2)
        self.assertTrue(self.b.accept(w1))
        self.assertTrue(b2.accept(w2))
        self.assertEqual(self.b.snapshot(), b2.snapshot())
        self.assertEqual(self.read(), b2.retrieve(self.handle, READER))

    def test_05_semantic_revocation_and_correction_same_wire(self):
        a2, b2 = make_pair(self.key, self.handle)
        self.addCleanup(a2.close)
        self.addCleanup(b2.close)
        w1 = self.change()
        a2.change("fixture-record", None, "fixture-revoked", "fixture-revoker")
        w2 = a2.notices(AUDIENCE)[0]
        self.assertEqual(w1, w2)
        self.assertTrue(self.b.accept(w1))
        self.assertTrue(b2.accept(w2))
        self.assertEqual(self.b.snapshot(), b2.snapshot())

    def test_06_replay_is_idempotent(self):
        wire = self.change()
        self.assertTrue(self.b.accept(wire))
        before = self.b.snapshot()
        for _ in range(10):
            self.assertTrue(self.b.accept(wire))
        self.assertEqual(self.b.snapshot(), before)
        self.assertEqual(self.b.tombstones(), 1)

    def test_07_notice_precedes_delayed_payload(self):
        a2, b2 = make_pair(self.key, self.handle, import_first=False)
        self.addCleanup(a2.close)
        self.addCleanup(b2.close)
        a2.change("fixture-record", NEW, REASON, SOURCE)
        self.assertTrue(b2.accept(a2.notices(AUDIENCE)[0]))
        self.assertFalse(b2.import_export(self.handle, ISSUER, OLD))
        self.assertEqual(b2.retrieve(self.handle, READER), UNAVAILABLE)

    def test_08_reimport_after_invalidation_cannot_resurrect(self):
        self.assertTrue(self.b.accept(self.change()))
        self.assertFalse(self.b.import_export(self.handle, ISSUER, OLD))
        self.assertEqual(self.read(), UNAVAILABLE)

    def test_09_read_regrant_cannot_resurrect(self):
        self.b.grant_read(self.handle, READER, False)
        self.assertTrue(self.b.accept(self.change()))
        self.b.grant_read(self.handle, READER, True)
        self.assertEqual(self.read(), UNAVAILABLE)

    def test_10_read_acl_does_not_grant_invalidation_authority(self):
        a2, b2 = make_pair(self.key, self.handle, receiver_signal=False)
        self.addCleanup(a2.close)
        self.addCleanup(b2.close)
        a2.change("fixture-record", NEW, REASON, SOURCE)
        self.assertFalse(b2.accept(a2.notices(AUDIENCE)[0]))
        self.assertEqual(b2.retrieve(self.handle, READER)["value"], OLD)

    def test_11_source_signal_permission_is_separate(self):
        a2, b2 = make_pair(self.key, self.handle, source_signal=False)
        self.addCleanup(a2.close)
        self.addCleanup(b2.close)
        a2.change("fixture-record", NEW, REASON, SOURCE)
        self.assertEqual(a2.notices(AUDIENCE), [])
        self.assertEqual(b2.retrieve(self.handle, READER)["value"], OLD)

    def test_12_invalid_mac_is_rejected_without_state_change(self):
        wire = self.change()
        data = parse_notice(wire)
        data["mac"] = ("0" if data["mac"][0] != "0" else "1") + data["mac"][1:]
        before = self.b.snapshot()
        self.assertFalse(self.b.accept(canonical(data)))
        self.assertEqual(self.b.snapshot(), before)
        self.assertEqual(self.read()["value"], OLD)

    def test_13_modified_handle_rejected_even_if_known(self):
        other = secrets.token_hex(16)
        self.b.bind(other, ISSUER)
        self.b.grant_read(other, READER, True)
        self.assertTrue(self.b.import_export(other, ISSUER, "fixture-other"))
        obj = parse_notice(self.change())
        obj["handle"] = other
        before = self.b.snapshot()
        self.assertFalse(self.b.accept(canonical(obj)))
        self.assertEqual(self.b.snapshot(), before)

    def test_14_valid_mac_unknown_handle_rejected(self):
        forged_scope = make_notice(ISSUER, AUDIENCE, secrets.token_hex(16),
                                   self.key)
        before = self.b.snapshot()
        self.assertFalse(self.b.accept(forged_scope))
        self.assertEqual(self.b.snapshot(), before)

    def test_15_wrong_audience_rejected_even_with_valid_mac(self):
        wire = make_notice(ISSUER, "synthetic-other", self.handle, self.key)
        self.assertFalse(self.b.accept(wire))
        self.assertEqual(self.read()["value"], OLD)

    def test_16_wrong_issuer_rejected(self):
        wire = make_notice("synthetic-impostor", AUDIENCE, self.handle, self.key)
        self.assertFalse(self.b.accept(wire))
        self.assertEqual(self.read()["value"], OLD)

    def test_17_wrong_channel_key_rejected(self):
        other_key = secrets.token_bytes(32)
        wire = make_notice(ISSUER, AUDIENCE, self.handle, other_key)
        self.assertFalse(self.b.accept(wire))
        self.assertEqual(self.read()["value"], OLD)

    def test_18_valid_mac_extra_private_field_still_rejected(self):
        body = {**unsigned(ISSUER, AUDIENCE, self.handle), "reason": REASON}
        wire = sign(body, self.key)
        before = self.b.snapshot()
        self.assertFalse(self.b.accept(wire))
        self.assertEqual(self.b.snapshot(), before)

    def test_19_duplicate_malformed_and_oversize_rejected(self):
        wire = self.change()
        duplicate = b'{"op":"invalidate/v1",' + wire[1:]
        before = self.b.snapshot()
        for bad in (duplicate, b"not json", b"x"*513, wire+b" ",
                    b"[]", b'{"op":1}', b"\xff", 123):
            with self.subTest(bad_type=type(bad).__name__):
                self.assertFalse(self.b.accept(bad))
                self.assertEqual(self.b.snapshot(), before)

    def test_20_other_local_memory_unchanged(self):
        self.b.db.execute("INSERT INTO local_memory VALUES (?,?)",
                          ("fixture-local", "fixture-local-value"))
        self.b.db.commit()
        self.assertTrue(self.b.accept(self.change()))
        self.assertEqual(self.b.db.execute("SELECT * FROM local_memory")
                         .fetchall(), [("fixture-local", "fixture-local-value")])

    def test_21_other_export_unaffected(self):
        other = secrets.token_hex(16)
        self.a.seed("fixture-other", "fictional-other")
        old2 = self.a.export("fixture-other", AUDIENCE, other)
        self.b.bind(other, ISSUER)
        self.b.grant_read(other, READER, True)
        self.assertTrue(self.b.import_export(other, ISSUER, old2))
        self.assertTrue(self.b.accept(self.change()))
        self.assertEqual(self.b.retrieve(other, READER)["value"], old2)

    def test_22_independent_invalidations_commute(self):
        other = secrets.token_hex(16)
        self.a.seed("fixture-other", "fictional-other")
        old2 = self.a.export("fixture-other", AUDIENCE, other)
        self.b.bind(other, ISSUER)
        self.b.grant_read(other, READER, True)
        self.b.import_export(other, ISSUER, old2)
        w1 = self.change()
        self.a.change("fixture-other", "private-second", REASON, SOURCE)
        w2 = next(w for w in self.a.notices(AUDIENCE) if w != w1)
        self.assertTrue(self.b.accept(w2))  # reversed delivery order
        self.assertTrue(self.b.accept(w1))
        self.assertEqual(self.read(), UNAVAILABLE)
        self.assertEqual(self.b.retrieve(other, READER), UNAVAILABLE)
        self.assertEqual(self.b.tombstones(), 2)

    def test_23_outbox_retry_remains_identical_and_no_update_count(self):
        w1 = self.change()
        self.a.change("fixture-record", "private-later-correction",
                      "private-later-reason", "private-later-source")
        self.assertEqual(self.a.notices(AUDIENCE), [w1])
        self.assertTrue(self.b.accept(w1))

    def test_24_audiences_have_distinct_random_handles(self):
        audience2, key2 = "synthetic-other", secrets.token_bytes(32)
        self.a.keys[audience2] = key2
        other = secrets.token_hex(16)
        self.a.export("fixture-record", audience2, other)
        w1 = self.change()
        w2 = self.a.notices(audience2)[0]
        self.assertEqual(parse_notice(w1)["handle"], self.handle)
        self.assertEqual(parse_notice(w2)["handle"], other)
        self.assertNotEqual(self.handle, other)
        self.assertNotIn(other.encode(), w1)
        self.assertNotIn(self.handle.encode(), w2)
        self.assertFalse(self.b.accept(w2))

    def test_25_receiver_tombstone_survives_normal_sql_mutation(self):
        self.assertTrue(self.b.accept(self.change()))
        with self.assertRaises(sqlite3.IntegrityError), self.b.db:
            self.b.db.execute("DELETE FROM tombstone")
        with self.assertRaises(sqlite3.IntegrityError), self.b.db:
            self.b.db.execute("INSERT INTO imported VALUES (?,?)",
                              (self.handle, OLD))
        self.assertEqual(self.read(), UNAVAILABLE)

    def test_26_fresh_export_is_separate_explicit_action(self):
        self.assertTrue(self.b.accept(self.change()))
        with self.assertRaises(ValueError):
            self.a.export("fixture-record", AUDIENCE, secrets.token_hex(16))
        new_handle = secrets.token_hex(16)
        self.a.seed("fixture-explicitly-shared-new-snapshot", NEW)
        shared_now = self.a.export("fixture-explicitly-shared-new-snapshot",
                                   AUDIENCE, new_handle)
        self.b.bind(new_handle, ISSUER)
        self.b.grant_read(new_handle, READER, True)
        self.assertTrue(self.b.import_export(new_handle, ISSUER, shared_now))
        self.assertEqual(self.b.retrieve(new_handle, READER)["value"], NEW)
        self.assertEqual(self.read(), UNAVAILABLE)

    def test_27_two_database_integrity_checks_and_no_disk_database(self):
        self.assertTrue(self.b.accept(self.change()))
        for db in (self.a.db, self.b.db):
            self.assertEqual(db.execute("PRAGMA database_list").fetchone()[2], "")
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0],
                             "ok")
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_28_process_isolation_and_independent_permissioned_stores(self):
        before, after, wire, snapshot, source_pid, receiver_pid, private_markers = process_demo()
        self.assertNotEqual(source_pid, receiver_pid)
        self.assertEqual(before["value"], OLD)
        self.assertEqual(after, UNAVAILABLE)
        self.assertEqual(set(parse_notice(wire)), FIELDS)
        for marker in private_markers:
            self.assertNotIn(marker.encode(), wire)
            self.assertNotIn(marker, snapshot)


    def test_29_all_eight_independent_permission_combinations(self):
        for source_signal, receiver_signal, reader_access in product(
                (False, True), repeat=3):
            with self.subTest(source=source_signal, receiver=receiver_signal,
                              reader=reader_access):
                a, b = make_pair(self.key, self.handle,
                                 source_signal=source_signal,
                                 receiver_signal=receiver_signal)
                try:
                    b.grant_read(self.handle, READER, reader_access)
                    a.change("fixture-record", NEW, REASON, SOURCE)
                    notices = a.notices(AUDIENCE)
                    self.assertEqual(len(notices), int(source_signal))
                    if notices:
                        self.assertEqual(b.accept(notices[0]), receiver_signal)
                    self.assertEqual(b.tombstones(),
                                     int(source_signal and receiver_signal))
                    # Local permission changes cannot undo a delivered,
                    # authorized notice. If delivery was not authorized,
                    # the receiver still knows only the old content.
                    b.grant_read(self.handle, READER, True)
                    expected = (UNAVAILABLE if source_signal and receiver_signal
                                else {"status": "available", "value": OLD})
                    self.assertEqual(b.retrieve(self.handle, READER), expected)
                finally:
                    a.close()
                    b.close()

    def test_30_source_update_and_outbox_are_atomic(self):
        self.a.db.executescript("""
            CREATE TRIGGER injected_outbox_failure BEFORE INSERT ON outbox
            BEGIN SELECT RAISE(ABORT,'fixture injected write failure'); END;
        """)
        with self.assertRaises(sqlite3.IntegrityError):
            self.a.change("fixture-record", NEW, REASON, SOURCE)
        self.assertEqual(self.a.notices(AUDIENCE), [])
        self.assertEqual(self.a.db.execute(
            "SELECT value,invalidated FROM records WHERE name=?",
            ("fixture-record",)).fetchone(), (OLD, 0))

    def test_31_receiver_tombstone_and_payload_removal_are_atomic(self):
        wire = self.change()
        self.b.db.executescript("""
            CREATE TRIGGER injected_delete_failure BEFORE DELETE ON imported
            BEGIN SELECT RAISE(ABORT,'fixture injected write failure'); END;
        """)
        with self.assertRaises(sqlite3.IntegrityError):
            self.b.accept(wire)
        self.assertEqual(self.b.tombstones(), 0)
        self.assertEqual(self.read()["value"], OLD)
        self.b.db.execute("DROP TRIGGER injected_delete_failure")
        self.assertTrue(self.b.accept(wire))
        self.assertEqual(self.read(), UNAVAILABLE)


def source_worker(conn, key, handle, private_markers):
    """Spawned process receives fresh private fixtures; receiver does not."""
    a = SourceSystem({AUDIENCE: key})
    try:
        a.seed("fixture-record", OLD)
        old = a.export("fixture-record", AUDIENCE, handle)
        conn.send((old, os.getpid()))
        # Random private fixture inputs were provisioned only to this worker.
        a.change("fixture-record", *private_markers)
        conn.send(a.notices(AUDIENCE)[0])
    finally:
        a.close()
        conn.close()


def receiver_worker(conn, key, handle):
    """Spawned process: input is old authorized payload and notice bytes."""
    b = ReceivingSystem({ISSUER: key})
    try:
        b.bind(handle, ISSUER)
        b.grant_read(handle, READER, True)
        old = conn.recv()
        if not b.import_export(handle, ISSUER, old):
            raise RuntimeError("initial import failed")
        conn.send((b.retrieve(handle, READER), os.getpid()))
        wire = conn.recv()
        if not b.accept(wire):
            raise RuntimeError("notice rejected")
        conn.send((b.retrieve(handle, READER), b.snapshot()))
    finally:
        b.close()
        conn.close()


def recv_timeout(conn, timeout=10):
    if not conn.poll(timeout):
        raise TimeoutError("worker did not respond")
    return conn.recv()


def process_demo():
    # Spawn, rather than fork, so neither live SQLite connection is inherited.
    # This parent routes only the authorized old value and serialized notice;
    # no DB handle, correction, reason, or provenance reaches the receiver.
    ctx = mp.get_context("spawn")
    key, handle = secrets.token_bytes(32), secrets.token_hex(16)
    # New private tokens are generated at runtime, not constants in shared
    # source code. The harness knows them for negative-disclosure assertions.
    private_markers = tuple(
        prefix + secrets.token_hex(24)
        for prefix in ("private-value-", "private-reason-", "private-source-"))
    ap, ac = ctx.Pipe()
    bp, bc = ctx.Pipe()
    a = ctx.Process(target=source_worker, args=(ac, key, handle, private_markers))
    b = ctx.Process(target=receiver_worker, args=(bc, key, handle))
    try:
        a.start()
        b.start()
        ac.close()
        bc.close()
        old, source_pid = recv_timeout(ap)
        bp.send(old)
        before, receiver_pid = recv_timeout(bp)
        wire = recv_timeout(ap)
        bp.send(wire)
        after, snapshot = recv_timeout(bp)
        for worker in (a, b):
            worker.join(10)
            if worker.exitcode != 0:
                raise RuntimeError("worker failed")
        return before, after, wire, snapshot, source_pid, receiver_pid, private_markers
    finally:
        for conn in (ap, ac, bp, bc):
            conn.close()
        for worker in (a, b):
            if worker.pid is not None:
                if worker.is_alive():
                    worker.terminate()
                worker.join()


def main():
    print("Tree Rings | blind cross-system invalidation (synthetic)")
    print(f"Python {sys.version.split()[0]} | SQLite {sqlite3.sqlite_version}")
    print("Two SQLite :memory: databases; separate OS processes demonstrated.")
    before, after, wire, _, apid, bpid, _ = process_demo()
    print("Distinct endpoint processes:", apid != bpid)
    print("Before notice:", json.dumps(before, sort_keys=True))
    print("Wire notice:", wire.decode("ascii"))
    print("Wire bytes:", len(wire))
    print("After notice:", json.dumps(after, sort_keys=True))
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(
        BlindInvalidationTests)
    result = unittest.TextTestRunner(stream=sys.stdout, verbosity=2).run(suite)
    passed = result.testsRun - len(result.failures) - len(result.errors) - len(result.skipped)
    print(f"RESULT: {passed}/{result.testsRun} test cases passed; "
          f"{len(result.failures)} failures; {len(result.errors)} errors; "
          f"{len(result.skipped)} skipped.")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
