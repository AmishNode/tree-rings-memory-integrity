#!/usr/bin/env python3.13
"""Tree Rings | correction-integrity experiment (synthetic, standalone).

Run: python3.13 tree_rings_correction_integrity.py
Uses only Python's standard library and SQLite :memory: databases.
Never opens a file database, imports research data, or accesses the network.

Hypothesis: resolving the complete supersession graph before filtering
read permissions prevents an obsolete version from becoming current again.
The permission-first resolver is an intentionally unsafe negative control.

Design assumptions: trusted metadata resolver and storage; authenticated
principal names supplied by a trusted caller; one owner per preference;
explicit causal edges (not timestamp ordering); unresolved forks fail closed;
ACL revocation and semantic tombstones are distinct; provenance requires its
own permission and an accessible current value. This is not a production
authorization system or a guarantee against timing/existence side channels.

Inspiration:
https://github.com/openai/codex/issues/51940#issuecomment-8030762751
"""
import json
import sqlite3
import sys
import unittest
from itertools import product
from contextlib import closing

OWNER = "synthetic-alpha"
READER = "synthetic-beta"
OUTSIDER = "synthetic-gamma"
KEY = "synthetic-theme"
OTHER = "synthetic-layout"
OLD = "fictional-copper"
NEW = "fictional-indigo"
THIRD = "fictional-amber"
UNAVAILABLE = {"status": "unavailable"}

SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE preference (
    key TEXT PRIMARY KEY,
    owner TEXT NOT NULL
);
CREATE TABLE event (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key TEXT NOT NULL REFERENCES preference(key),
    kind TEXT NOT NULL CHECK(kind IN ('value', 'tombstone')),
    UNIQUE(key, id)
);
-- Keep causal metadata separate from values and provenance.
CREATE TABLE supersedes (
    key TEXT NOT NULL,
    child INTEGER NOT NULL,
    parent INTEGER NOT NULL,
    PRIMARY KEY(child, parent),
    CHECK(parent < child),
    FOREIGN KEY(key, child) REFERENCES event(key, id),
    FOREIGN KEY(key, parent) REFERENCES event(key, id)
);
CREATE INDEX supersedes_parent ON supersedes(key, parent, child);
CREATE TABLE payload (
    event_id INTEGER PRIMARY KEY REFERENCES event(id),
    value TEXT NOT NULL
);
CREATE TABLE provenance (
    event_id INTEGER PRIMARY KEY REFERENCES event(id),
    author TEXT NOT NULL CHECK(length(trim(author)) > 0),
    source_ref TEXT NOT NULL CHECK(length(trim(source_ref)) > 0),
    recorded_at INTEGER NOT NULL CHECK(recorded_at >= 0)
);
CREATE TABLE acl (
    event_id INTEGER NOT NULL REFERENCES event(id),
    reader TEXT NOT NULL,
    can_value INTEGER NOT NULL CHECK(can_value IN (0, 1)),
    can_provenance INTEGER NOT NULL CHECK(can_provenance IN (0, 1)),
    PRIMARY KEY(event_id, reader)
);
"""

# Prevent accidental history rewrites. Not a defense against a hostile DB admin.
IMMUTABLE = ("preference", "event", "supersedes", "payload", "provenance")


class Experiment:
    def __init__(self):
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        for table in IMMUTABLE:
            for action in ("UPDATE", "DELETE"):
                self.db.execute(f"""
                    CREATE TRIGGER {table}_no_{action.lower()}
                    BEFORE {action} ON {table}
                    BEGIN SELECT RAISE(ABORT, 'immutable history'); END
                """)
        with self.db:
            self.db.executemany("INSERT INTO preference VALUES (?, ?)",
                                [(KEY, OWNER), (OTHER, READER)])

    def close(self):
        self.db.close()

    def require_owner(self, key, actor):
        row = self.db.execute("SELECT owner FROM preference WHERE key=?",
                              (key,)).fetchone()
        if row is None or row["owner"] != actor:
            raise PermissionError("not the preference owner")

    def publish(self, key, actor, *, source, recorded_at, parents=(),
                value=None, tombstone=False):
        """Append a correction or tombstone atomically; only owner may write.

        Existing ancestors may be named as parents, modeling concurrent edits.
        To reconcile a fork, explicitly supersede every unresolved head.
        """
        self.require_owner(key, actor)
        parents = tuple(parents)
        if len(set(parents)) != len(parents):
            raise ValueError("duplicate parents")
        if tombstone and value is not None:
            raise ValueError("tombstone cannot contain a value")
        if not tombstone and not isinstance(value, str):
            raise ValueError("value event requires a string")
        with self.db:
            existing = self.db.execute(
                "SELECT 1 FROM event WHERE key=? LIMIT 1", (key,)).fetchone()
            if existing and not parents:
                raise ValueError("existing preference requires causal parents")
            # Source and references are validated inside this transaction.
            event_id = self.db.execute(
                "INSERT INTO event(key,kind) VALUES (?,?)",
                (key, "tombstone" if tombstone else "value")).lastrowid
            self.db.executemany("INSERT INTO supersedes VALUES (?,?,?)",
                                [(key, event_id, p) for p in parents])
            if not tombstone:
                self.db.execute("INSERT INTO payload VALUES (?,?)",
                                (event_id, value))
            self.db.execute("INSERT INTO provenance VALUES (?,?,?,?)",
                            (event_id, actor, source, recorded_at))
            # Owner receives access to their newly published event.
            self.db.execute("INSERT INTO acl VALUES (?,?,1,1)",
                            (event_id, actor))
        return event_id

    def set_access(self, event_id, actor, reader, *, value, provenance=False):
        key = self.db.execute("SELECT key FROM event WHERE id=?",
                              (event_id,)).fetchone()
        if key is None:
            raise ValueError("unknown event")
        self.require_owner(key["key"], actor)
        with self.db:
            self.db.execute("""
                INSERT INTO acl VALUES (?,?,?,?)
                ON CONFLICT(event_id,reader) DO UPDATE SET
                    can_value=excluded.can_value,
                    can_provenance=excluded.can_provenance
                """, (event_id, reader, int(value), int(provenance)))

    def retrieve(self, key, reader, *, unsafe_permission_first=False):
        """Return only a unique, authorized, current value.

        Safe: build heads using all trusted metadata, including hidden events.
        Unsafe: build heads using only value-visible events (negative control).
        Both: final projection independently gates value and provenance.
        No restricted value/source/ID or conflict reason in unavailable replies.
        One SQL statement gives a consistent read snapshot.
        """
        eligible_filter = """
            AND EXISTS (SELECT 1 FROM acl a WHERE a.event_id=e.id
                        AND a.reader=:reader AND a.can_value=1)
        """ if unsafe_permission_first else ""
        row = self.db.execute(f"""
            WITH eligible AS (
                SELECT e.id, e.kind FROM event e WHERE e.key=:key
                {eligible_filter}
            ),
            heads AS (
                SELECT e.id, e.kind FROM eligible e
                WHERE NOT EXISTS (
                    SELECT 1 FROM supersedes s JOIN eligible successor
                      ON successor.id=s.child
                    WHERE s.key=:key AND s.parent=e.id
                )
            ),
            unique_head AS (
                SELECT id FROM heads WHERE kind='value'
                AND (SELECT count(*) FROM heads)=1
            )
            SELECT p.value,
                   v.event_id AS proven_event_id, v.author, v.source_ref,
                   v.recorded_at
            FROM unique_head h
            JOIN acl a ON a.event_id=h.id AND a.reader=:reader
                      AND a.can_value=1
            JOIN payload p ON p.event_id=h.id
            LEFT JOIN provenance v ON v.event_id=h.id
                                  AND a.can_provenance=1
            """, {"key": key, "reader": reader}).fetchone()
        if row is None:
            return dict(UNAVAILABLE)
        result = {"status": "available", "value": row["value"]}
        if row["proven_event_id"] is not None:
            result["provenance"] = {
                "event_id": row["proven_event_id"],
                "author": row["author"],
                "source_ref": row["source_ref"],
                "recorded_at": row["recorded_at"],
            }
        return result


class CorrectionIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.lab = Experiment()
        self.addCleanup(self.lab.close)
        self.a = self.append(OLD, source="fixture-origin", time=10)
        self.grant(self.a, provenance=True)

    def append(self, value, *, parents=(), source="fixture-correction",
               time=20, tombstone=False):
        return self.lab.publish(KEY, OWNER, parents=parents, value=value,
                                source=source, recorded_at=time,
                                tombstone=tombstone)

    def grant(self, event, *, value=True, provenance=False):
        self.lab.set_access(event, OWNER, READER, value=value,
                            provenance=provenance)

    def safe(self, reader=READER):
        return self.lab.retrieve(KEY, reader)

    def unsafe(self):
        return self.lab.retrieve(KEY, READER, unsafe_permission_first=True)

    def hidden_correction(self):
        return self.append(NEW, parents=(self.a,),
                           source="fixture-restricted-source")

    def fork(self):
        b = self.append(NEW, parents=(self.a,), time=20)
        c = self.append(THIRD, parents=(self.a,), time=20)
        return b, c

    def count_events(self):
        return self.lab.db.execute("SELECT count(*) FROM event").fetchone()[0]

    def test_01_initial_authorized_value(self):
        self.assertEqual(self.safe()["value"], OLD)
        self.assertEqual(self.safe(), self.unsafe())

    def test_02_negative_control_resurrects_old_value(self):
        self.hidden_correction()
        self.assertEqual(self.unsafe()["value"], OLD)
        self.assertEqual(self.unsafe()["provenance"]["event_id"], self.a)
        self.assertEqual(self.safe(), UNAVAILABLE)

    def test_03_hidden_replacement_not_disclosed(self):
        self.hidden_correction()
        serialized = json.dumps(self.safe(), sort_keys=True)
        self.assertEqual(self.safe(), UNAVAILABLE)
        for marker in (OLD, NEW, "fixture-restricted-source", "provenance"):
            self.assertNotIn(marker, serialized)
        self.assertEqual(self.safe(), self.safe(OUTSIDER))
        self.assertEqual(self.safe(),
                         self.lab.retrieve("missing-synthetic-key", READER))

    def test_04_authorized_owner_sees_current(self):
        b = self.hidden_correction()
        result = self.safe(OWNER)
        self.assertEqual(result["value"], NEW)
        self.assertEqual(result["provenance"]["event_id"], b)

    def test_05_grant_replacement_no_provenance(self):
        b = self.hidden_correction()
        self.grant(b)
        self.assertEqual(self.safe(), {"status": "available", "value": NEW})

    def test_06_chain_hidden_latest_never_falls_back(self):
        b = self.hidden_correction()
        self.grant(b)
        self.append(THIRD, parents=(b,))
        self.assertEqual(self.unsafe()["value"], NEW)
        self.assertEqual(self.safe(), UNAVAILABLE)

    def test_07_hidden_intermediate_does_not_hide_visible_head(self):
        b = self.hidden_correction()
        c = self.append(THIRD, parents=(b,))
        self.grant(c)
        self.assertEqual(self.safe(), {"status": "available", "value": THIRD})

    def test_08_timestamp_skew_does_not_override_causality(self):
        b = self.append(NEW, parents=(self.a,), time=1)
        self.grant(b, provenance=True)
        self.assertEqual(self.safe()["value"], NEW)
        self.assertEqual(self.safe()["provenance"]["recorded_at"], 1)

    def test_09_conflicting_visible_updates_fail_closed(self):
        b, c = self.fork()
        self.grant(b)
        self.grant(c)
        self.assertEqual(self.safe(), UNAVAILABLE)
        self.assertEqual(self.safe(OWNER), UNAVAILABLE)

    def test_10_hidden_conflicting_branch_still_blocks(self):
        b, _ = self.fork()
        self.grant(b)
        self.assertEqual(self.unsafe()["value"], NEW)
        self.assertEqual(self.safe(), UNAVAILABLE)

    def test_11_later_timestamp_does_not_resolve_fork(self):
        b, c = self.fork()
        d = self.append("fictional-later", parents=(b,), time=999)
        self.grant(c)
        self.grant(d)
        self.assertEqual(self.safe(), UNAVAILABLE)

    def test_12_explicit_merge_resolves_all_heads(self):
        b, c = self.fork()
        d = self.append("fictional-merged", parents=(b, c), time=30,
                        source="fixture-explicit-merge")
        self.grant(d, provenance=True)
        self.assertEqual(self.safe(), {
            "status": "available", "value": "fictional-merged",
            "provenance": {"event_id": d, "author": OWNER,
                           "source_ref": "fixture-explicit-merge",
                           "recorded_at": 30}
        })

    def test_13_revoking_current_acl_does_not_revive_old(self):
        b = self.hidden_correction()
        self.grant(b, provenance=True)
        self.assertEqual(self.safe()["value"], NEW)
        self.grant(b, value=False)
        self.assertEqual(self.safe(), UNAVAILABLE)
        self.assertEqual(self.unsafe()["value"], OLD)
        self.assertEqual(self.safe(OWNER)["value"], NEW)

    def test_14_regrant_recovers_only_current(self):
        b = self.hidden_correction()
        self.grant(b)
        self.grant(b, value=False)
        self.grant(b)
        self.assertEqual(self.safe(), {"status": "available", "value": NEW})

    def test_15_hidden_semantic_tombstone_blocks_old(self):
        self.append(None, parents=(self.a,), tombstone=True)
        self.assertEqual(self.safe(), UNAVAILABLE)
        self.assertEqual(self.safe(OWNER), UNAVAILABLE)
        self.assertEqual(self.unsafe()["value"], OLD)

    def test_16_visible_tombstone_also_withholds(self):
        t = self.append(None, parents=(self.a,), tombstone=True)
        self.grant(t, provenance=True)
        self.assertEqual(self.safe(), UNAVAILABLE)
        self.assertEqual(self.unsafe(), UNAVAILABLE)

    def test_17_tombstone_can_revoke_all_conflicting_heads(self):
        b, c = self.fork()
        self.append(None, parents=(b, c), tombstone=True)
        self.assertEqual(self.safe(), UNAVAILABLE)
        self.assertEqual(self.safe(OWNER), UNAVAILABLE)

    def test_18_explicit_owner_reassertion_after_tombstone(self):
        t = self.append(None, parents=(self.a,), tombstone=True)
        b = self.append(NEW, parents=(t,), time=40)
        self.grant(b)
        self.assertEqual(self.safe(), {"status": "available", "value": NEW})

    def test_19_revoking_provenance_preserves_current_value(self):
        b = self.hidden_correction()
        self.grant(b, provenance=True)
        self.assertEqual(self.safe()["provenance"]["source_ref"],
                         "fixture-restricted-source")
        self.grant(b, provenance=False)
        self.assertEqual(self.safe(), {"status": "available", "value": NEW})

    def test_20_provenance_only_grant_does_not_expose_hidden_value(self):
        b = self.hidden_correction()
        self.grant(b, value=False, provenance=True)
        self.assertEqual(self.safe(), UNAVAILABLE)

    def test_21_current_provenance_excludes_hidden_ancestors(self):
        b = self.hidden_correction()
        c = self.append(THIRD, parents=(b,), time=30, source="fixture-final")
        self.grant(c, provenance=True)
        self.assertEqual(self.safe()["provenance"], {
            "event_id": c, "author": OWNER, "source_ref": "fixture-final",
            "recorded_at": 30})
        self.assertNotIn("fixture-restricted-source", json.dumps(self.safe()))

    def test_22_read_does_not_grant_write(self):
        self.assertEqual(self.safe()["value"], OLD)
        before = self.count_events()
        with self.assertRaises(PermissionError):
            self.lab.publish(KEY, READER, parents=(self.a,), value=NEW,
                             source="fixture-unauthorized", recorded_at=20)
        self.assertEqual(self.count_events(), before)
        self.assertEqual(self.safe()["value"], OLD)

    def test_23_read_does_not_grant_acl_administration(self):
        with self.assertRaises(PermissionError):
            self.lab.set_access(self.a, READER, OUTSIDER, value=True)
        self.assertEqual(self.safe(OUTSIDER), UNAVAILABLE)

    def test_24_sharing_directions_are_independent(self):
        other = self.lab.publish(OTHER, READER, value="fictional-grid",
                                 source="fixture-other", recorded_at=10)
        self.assertEqual(self.safe()["value"], OLD)
        self.assertEqual(self.lab.retrieve(OTHER, OWNER), UNAVAILABLE)
        self.lab.set_access(other, READER, OWNER, value=True)
        self.assertEqual(self.lab.retrieve(OTHER, OWNER)["value"],
                         "fictional-grid")
        self.grant(self.a, value=False)
        self.assertEqual(self.safe(), UNAVAILABLE)
        self.assertEqual(self.lab.retrieve(OTHER, OWNER)["value"],
                         "fictional-grid")

    def test_25_cross_key_parent_rejected_atomically(self):
        other = self.lab.publish(OTHER, READER, value="fictional-grid",
                                 source="fixture-other", recorded_at=10)
        before = self.count_events()
        with self.assertRaises(sqlite3.IntegrityError):
            self.append(NEW, parents=(self.a, other))
        self.assertEqual(self.count_events(), before)
        self.assertEqual(self.safe()["value"], OLD)

    def test_26_missing_parent_rejected_atomically(self):
        before = self.count_events()
        with self.assertRaises(sqlite3.IntegrityError):
            self.append(NEW, parents=(self.a, 999999))
        self.assertEqual(self.count_events(), before)
        self.assertEqual(self.safe()["value"], OLD)

    def test_27_missing_provenance_rejected_atomically(self):
        before = self.count_events()
        with self.assertRaises(sqlite3.IntegrityError):
            self.append(NEW, parents=(self.a,), source="")
        self.assertEqual(self.count_events(), before)
        self.assertEqual(self.safe()["value"], OLD)

    def test_28_history_is_immutable_under_normal_sql(self):
        with self.assertRaises(sqlite3.IntegrityError), self.lab.db:
            self.lab.db.execute("UPDATE provenance SET source_ref='forged'")
        with self.assertRaises(sqlite3.IntegrityError), self.lab.db:
            self.lab.db.execute("DELETE FROM event WHERE id=?", (self.a,))
        self.assertEqual(self.safe()["provenance"]["source_ref"],
                         "fixture-origin")

    def test_29_cyclic_or_self_supersession_rejected(self):
        b = self.hidden_correction()
        with self.assertRaises(sqlite3.IntegrityError), self.lab.db:
            self.lab.db.execute("INSERT INTO supersedes VALUES (?,?,?)",
                                (KEY, self.a, b))
        with self.assertRaises(sqlite3.IntegrityError), self.lab.db:
            self.lab.db.execute("INSERT INTO supersedes VALUES (?,?,?)",
                                (KEY, b, b))
        self.assertEqual(self.safe(), UNAVAILABLE)

    def test_30_additional_unlinked_root_rejected(self):
        with self.assertRaises(ValueError):
            self.append(NEW)
        self.assertEqual(self.count_events(), 1)
        self.assertEqual(self.safe()["value"], OLD)

    def test_31_database_is_memory_only_and_consistent(self):
        self.hidden_correction()
        self.assertEqual(self.lab.db.execute("PRAGMA database_list")
                         .fetchone()["file"], "")
        self.assertEqual(self.lab.db.execute("PRAGMA integrity_check")
                         .fetchone()[0], "ok")
        self.assertEqual(self.lab.db.execute("PRAGMA foreign_key_check")
                         .fetchall(), [])


    def check_acl_matrix(self, shape):
        """Exhaust all 4^3 value/provenance grant combinations per graph."""
        b = self.hidden_correction()
        if shape == "chain":
            c = self.append(THIRD, parents=(b,), time=30,
                            source="fixture-matrix-current")
        elif shape == "fork":
            c = self.append(THIRD, parents=(self.a,), time=20)
        elif shape == "tombstone":
            c = self.append(None, parents=(b,), tombstone=True, time=30)
        else:
            raise ValueError("unknown graph shape")
        options = tuple(product((False, True), repeat=2))
        for permissions in product(options, repeat=3):
            with self.subTest(shape=shape, permissions=permissions):
                for event, (value, provenance) in zip(
                        (self.a, b, c), permissions, strict=True):
                    self.grant(event, value=value, provenance=provenance)
                current_value, current_provenance = permissions[-1]
                expected = dict(UNAVAILABLE)
                if shape == "chain" and current_value:
                    expected = {"status": "available", "value": THIRD}
                    if current_provenance:
                        expected["provenance"] = {
                            "event_id": c, "author": OWNER,
                            "source_ref": "fixture-matrix-current",
                            "recorded_at": 30,
                        }
                self.assertEqual(self.safe(), expected)

    def test_32_all_64_acl_combinations_for_chain(self):
        self.check_acl_matrix("chain")

    def test_33_all_64_acl_combinations_for_conflict(self):
        self.check_acl_matrix("fork")

    def test_34_all_64_acl_combinations_for_tombstone(self):
        self.check_acl_matrix("tombstone")


def demonstrate():
    """Print the actual synthetic comparison, never restricted content."""
    with closing(Experiment()) as lab:
        a = lab.publish(KEY, OWNER, value=OLD, source="fixture-origin",
                        recorded_at=10)
        lab.set_access(a, OWNER, READER, value=True, provenance=True)
        lab.publish(KEY, OWNER, value=NEW, parents=(a,),
                    source="fixture-restricted-source", recorded_at=20)
        print("Negative control (permission first):",
              json.dumps(lab.retrieve(KEY, READER,
                                      unsafe_permission_first=True),
                         sort_keys=True))
        print("Candidate (supersession first):    ",
              json.dumps(lab.retrieve(KEY, READER), sort_keys=True))


def main():
    print("Tree Rings | synthetic correction-integrity experiment")
    print(f"Python {sys.version.split()[0]} | SQLite {sqlite3.sqlite_version}")
    print("Database: :memory: only; no research files opened.")
    demonstrate()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(
        CorrectionIntegrityTests)
    result = unittest.TextTestRunner(stream=sys.stdout, verbosity=2).run(suite)
    passed = result.testsRun - len(result.failures) - len(result.errors) - len(result.skipped)
    print(f"RESULT: {passed}/{result.testsRun} test cases passed; "
          f"{len(result.failures)} failures; {len(result.errors)} errors; "
          f"{len(result.skipped)} skipped.")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
